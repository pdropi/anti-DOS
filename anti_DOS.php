<?php
/**
 * anti_DOS.php - limitador de requisições por IP usando memória compartilhada (shmop) + flock.
 *
 * Requisitos: PHP >= 7.4 com a extensão shmop. Incluir no topo das páginas (ou via auto_prepend_file).
 *
 * Como funciona:
 *  - A tabela é dividida em N segmentos de memória (num_segmentos). Cada IP cai sempre no mesmo
 *    segmento (hash do IP) e cada segmento tem o seu próprio lock, reduzindo a disputa entre workers.
 *  - Cada segmento guarda uma linha por IP: chave|bloqueado_até_ms|t1,t2,t3...
 *  - Cada IP guarda poucos timestamps, então o tamanho por IP é limitado. Se a memória encher,
 *    descarta os IPs mais antigos (nunca estoura).
 *  - Todo o ciclo ler -> alterar -> gravar roda sob flock, sem race condition.
 *
 * Falhas de infraestrutura (shmop ausente, sem permissão, exceção etc.):
 *  - a requisição PASSA (fail open) e a falha é registrada no log, no máximo 1x por minuto.
 *  - exceção: timeout do lock responde 429 com Retry-After: 1 (lock_timeout_acao), pois indica disputa alta, não defeito.
 *
 * Nunca pontuam: ips_liberados, IPs publicados do Googlebot/Bingbot (listas_bots) e,
 * se habilitado, o redirecionamento "/link" -> "/link/" (veja excecao_barra).
 */
(function () {

    // ---------------- CONFIGURAÇÃO ----------------
    $cfg = [
        // Memória compartilhada
        'num_segmentos'      => 4,        // mais segmentos = menos disputa de lock. Se reduzir, os antigos ficam órfãos (ipcrm)
        'shm_key'            => 202306,   // chave base: os segmentos usam shm_key, shm_key+1, ...
        'tamanho_shm'        => 131072,   // bytes POR segmento (~800 a 2000 IPs ativos cada). Pode mudar: o segmento é recriado sozinho
        'lock_file'          => '/dev/shm/anti_dos.lock', // base do nome (vira .0, .1, ...). Precisa ser gravável pelo usuário do PHP-FPM
        'lock_timeout_ms'    => 100,      // espera máxima pelo lock de um segmento
        'lock_timeout_acao'  => 'bloquear', // se estourar a espera: 'bloquear' (responde 429, Retry-After: 1) ou 'passa' (deixa passar)

        // Regra
        'intervalo'          => 0.9,      // janela em segundos (aceita fração)
        'qtd_max'            => 4,        // máximo de requisições permitidas dentro da janela
        'tempo_bloqueio'     => 15,       // segundos de bloqueio
        'renovar_bloqueio'   => true,     // se continuar insistindo durante o bloqueio, renova o tempo

        // Exceções (nunca pontuam)
        'ips_liberados'      => [],       // ex.: ['127.0.0.1', '::1', 'SEU.IP.AQUI']
        'listas_bots'        => [
            '/home/usr/listas_bots/googlebot.json',
            '/home/usr/listas_bots/bingbot.json',
        ],
        'bots_cache'         => '/dev/shm/anti_dos_bots.cache', // cache já processado das listas (refeito sozinho se os .json mudarem)
        'excecao_barra'      => true,     // não pontua URL atual == referer + "/" (ex.: /link/ vindo de /link)
        'excecao_extra'      => 6,        // teto: quantas dessas requisições "isentas" são toleradas na janela, além de qtd_max.
                                          // O Referer é controlado pelo cliente; sem teto, seria um jeito de burlar o limite.

        // Proxy / CDN
        'proxies_confiaveis' => [],       // IPs dos proxies/CDN (REMOTE_ADDR deles). Vazio = ignora cabeçalhos
        'header_ip_real'     => 'HTTP_CF_CONNECTING_IP', // ex.: HTTP_X_FORWARDED_FOR, HTTP_X_REAL_IP

        // Log
        'caminho_log'        => '/var/log/anti_DOS.log', // null ou '' desativa. Não deixar em local público
        'log_max_bytes'      => 5 * 1024 * 1024,         // acima disso para de logar bloqueios (use logrotate também)
        'falha_log_intervalo'=> 60,       // segundos mínimos entre registros de falhas de infraestrutura
    ];
    // ---------------- FIM DA CONFIGURAÇÃO ----------------

    // ===== Utilitários =====

    // Registra falha de infraestrutura no máximo 1x por intervalo (a "marca" é um arquivo cujo mtime serve de relógio)
    $registrar_falha = function ($motivo) use ($cfg) {
        $marca = $cfg['lock_file'] . '.falha';
        clearstatcache(true, $marca);
        $m = @filemtime($marca);
        if ($m !== false && (time() - $m) < $cfg['falha_log_intervalo']) return;
        @touch($marca);
        $texto = date('d/M/Y H:i:s') . ' - FALHA - ' . $motivo . PHP_EOL;
        if (!$cfg['caminho_log'] || @file_put_contents($cfg['caminho_log'], $texto, FILE_APPEND | LOCK_EX) === false) {
            error_log('anti_DOS: ' . $motivo); // log do PHP, se o arquivo próprio não for gravável
        }
    };

    // Rótulo legível para o log (IPv6 aparece como prefixo /64)
    $rotulo = function ($k) {
        if (strpos($k, 'v6:') === 0) {
            return inet_ntop(hex2bin(substr($k, 3)) . str_repeat("\0", 8)) . '/64';
        }
        return $k;
    };

    // Aplica a máscara /$len ao IP binário e devolve em hex (chave de busca)
    $mascara = function ($bin, $len) {
        $bytes = intdiv($len, 8);
        $resto = $len % 8;
        $m = substr($bin, 0, $bytes);
        if ($resto) {
            $m .= chr(ord($bin[$bytes]) & ((0xFF << (8 - $resto)) & 0xFF));
        }
        return bin2hex($m);
    };

    // Converte os .json (formato ipv4Prefix / ipv6Prefix) em tabelas de busca agrupadas por tamanho de máscara
    $construir = function (array $arquivos) use ($mascara) {
        $lista = ['v4' => [], 'v6' => []];
        $erros = [];
        foreach ($arquivos as $arq) {
            $json  = @file_get_contents($arq);
            $dados = ($json !== false) ? json_decode($json, true) : null;
            if (!is_array($dados) || !isset($dados['prefixes']) || !is_array($dados['prefixes'])) {
                $erros[] = $arq;
                continue;
            }
            foreach ($dados['prefixes'] as $p) {
                $cidr = is_array($p) ? ($p['ipv4Prefix'] ?? $p['ipv6Prefix'] ?? null) : null;
                if (!is_string($cidr) || strpos($cidr, '/') === false) continue;
                list($rede, $len) = explode('/', $cidr, 2);
                $b = @inet_pton($rede);
                if ($b === false || !ctype_digit($len)) continue;
                $len = (int) $len;
                if ($len < 1 || $len > strlen($b) * 8) continue;
                $lista[strlen($b) === 4 ? 'v4' : 'v6'][$len][$mascara($b, $len)] = true;
            }
        }
        return [$lista, $erros];
    };

    // Carrega a tabela de bots do cache; refaz o cache só quando algum .json muda (confere o mtime)
    $obter_bots = function () use ($cfg, $construir, $registrar_falha) {
        clearstatcache();
        $sig = '';
        foreach ($cfg['listas_bots'] as $arq) {
            $sig .= $arq . ':' . (int) @filemtime($arq) . ';';
        }
        $raw = @file_get_contents($cfg['bots_cache']);
        if ($raw !== false) {
            $c = @unserialize($raw, ['allowed_classes' => false]);
            if (is_array($c) && isset($c['sig'], $c['lista']) && $c['sig'] === $sig) {
                return $c['lista'];
            }
        }
        list($lista, $erros) = $construir($cfg['listas_bots']);
        if ($erros) {
            $registrar_falha('lista(s) de bots ilegível(is) ou inválida(s): ' . implode(', ', $erros)
                . ' (confira o caminho e a permissão do usuário do PHP-FPM)');
        }
        $tmp = $cfg['bots_cache'] . '.' . getmypid() . '.tmp';
        if (@file_put_contents($tmp, serialize(['sig' => $sig, 'lista' => $lista])) !== false) {
            @rename($tmp, $cfg['bots_cache']);   // troca atômica
        } else {
            $registrar_falha('não foi possível gravar o cache de bots em ' . $cfg['bots_cache']);
        }
        return $lista;
    };

    // O IP (binário) pertence a alguma faixa da lista?
    $eh_bot = function ($bin, $lista) use ($mascara) {
        foreach ($lista[strlen($bin) === 4 ? 'v4' : 'v6'] as $len => $conjunto) {
            if (isset($conjunto[$mascara($bin, $len)])) return true;
        }
        return false;
    };

    // URL atual == referer + "/" (mesmo host, mesmo query string)? Ex.: atual /link/ , referer /link
    $redirect_barra = function () {
        $ref = $_SERVER['HTTP_REFERER'] ?? '';
        $uri = $_SERVER['REQUEST_URI'] ?? '';
        if ($ref === '' || $uri === '') return false;
        $metodo = $_SERVER['REQUEST_METHOD'] ?? 'GET';
        if ($metodo !== 'GET' && $metodo !== 'HEAD') return false;

        $r = parse_url($ref);
        $u = parse_url($uri);
        if (!is_array($r) || !is_array($u) || empty($r['host']) || empty($r['path']) || empty($u['path'])) return false;

        $host_atual = strtolower((string) parse_url('//' . ($_SERVER['HTTP_HOST'] ?? ''), PHP_URL_HOST));
        if ($host_atual === '' || strtolower($r['host']) !== $host_atual) return false;

        if ($u['path'] !== $r['path'] . '/') return false;          // a única diferença é a "/" final da URL atual
        return ($u['query'] ?? '') === ($r['query'] ?? '');
    };

    // ===== Núcleo: contagem sob lock =====
    $nucleo = function ($chave, $excecao) use ($cfg, $registrar_falha, $rotulo) {
        $n         = max(1, (int) $cfg['num_segmentos']);
        $seg       = ($n > 1) ? (int) (abs(crc32($chave)) % $n) : 0;
        $shm_key   = (int) $cfg['shm_key'] + $seg;
        $lock_path = $cfg['lock_file'] . '.' . $seg;
        $extra     = $cfg['excecao_barra'] ? (int) $cfg['excecao_extra'] : 0;
        $passa     = ['acao' => 'passa'];

        // Lock exclusivo do segmento, com timeout (a proteção não pode virar gargalo)
        $lock = @fopen($lock_path, 'c');
        if (!$lock) {
            $registrar_falha('não foi possível abrir o arquivo de lock ' . $lock_path . ' (permissão?)');
            return $passa;
        }
        $obteve = false;
        $t0 = hrtime(true);
        do {
            if (flock($lock, LOCK_EX | LOCK_NB)) { $obteve = true; break; }
            usleep(300);
        } while ((hrtime(true) - $t0) / 1e6 < $cfg['lock_timeout_ms']);
        if (!$obteve) {
            fclose($lock);
            $registrar_falha('timeout ao obter o lock do segmento ' . $seg . ' (disputa alta)');
            return ($cfg['lock_timeout_acao'] === 'bloquear') ? ['acao' => '429', 'restante_ms' => 1000] : $passa;
        }

        $log         = [];
        $acao        = 'passa';
        $restante_ms = 0;

        try {
            // --- Memória compartilhada (recria o segmento se o tamanho configurado mudou) ---
            $tam_cfg = (int) $cfg['tamanho_shm'];
            $shm = @shmop_open($shm_key, 'c', 0600, $tam_cfg);
            if ($shm === false) {
                // Normalmente: segmento já existe com tamanho MENOR. Sob lock é seguro remover e recriar.
                $antigo = @shmop_open($shm_key, 'w', 0, 0);
                if ($antigo !== false) {
                    shmop_delete($antigo);
                    $shm = @shmop_open($shm_key, 'c', 0600, $tam_cfg);
                }
            } elseif (shmop_size($shm) !== $tam_cfg) {
                // Segmento existente é MAIOR: recria no tamanho certo (libera a sobra)
                shmop_delete($shm);
                $shm = @shmop_open($shm_key, 'c', 0600, $tam_cfg);
            }
            if ($shm === false) {
                $registrar_falha('shmop_open falhou na chave ' . $shm_key . ' (segmento de outro usuário/permissão ou limite do sistema?)');
                return $passa;
            }
            $cap = min($tam_cfg, shmop_size($shm)) - 8;   // 8 bytes iniciais = tamanho dos dados
            if ($cap < 256) {
                $registrar_falha('tamanho_shm muito pequeno');
                return $passa;
            }

            $tam   = (int) shmop_read($shm, 0, 8);
            $dados = ($tam > 0 && $tam <= $cap) ? shmop_read($shm, 8, $tam) : '';

            // --- Carrega e descarta o que expirou ---
            // Timestamps negativos = requisições "isentas" (exceção da barra): contam só para o teto combinado.
            $agora        = intdiv(hrtime(true), 1000000);   // milissegundos
            $intervalo_ms = (int) round($cfg['intervalo'] * 1000);
            $bloqueio_ms  = (int) ($cfg['tempo_bloqueio'] * 1000);
            $limite_ts    = $agora - $intervalo_ms;
            $entradas     = [];   // chave => [bloqueado_até, [timestamps]]

            if ($dados !== '') {
                foreach (explode("\n", $dados) as $linha) {
                    $p = explode('|', $linha, 3);
                    if (count($p) !== 3) continue;
                    $bloq   = (int) $p[1];
                    $tempos = [];
                    if ($p[2] !== '') {
                        foreach (explode(',', $p[2]) as $t) {
                            $t   = (int) $t;
                            $abs = abs($t);
                            if ($abs > $limite_ts && $abs <= $agora) $tempos[] = $t;
                        }
                    }
                    if ($bloq !== 0 && $bloq <= $agora) {     // bloqueio terminou
                        $bloq  = 0;
                        $log[] = [$p[0], 'desbloqueado'];
                    }
                    if ($bloq === 0 && !$tempos) continue;    // nada a lembrar sobre esse IP
                    $entradas[$p[0]] = [$bloq, $tempos];
                }
            }

            // --- Registra o acesso atual e decide ---
            $bloq   = 0;
            $tempos = [];
            if (isset($entradas[$chave])) {
                list($bloq, $tempos) = $entradas[$chave];
                unset($entradas[$chave]);                      // reinsere no fim (mais recente)
            }
            $tempos[] = $excecao ? -$agora : $agora;
            $max_guardar = (int) $cfg['qtd_max'] + $extra + 1;
            if (count($tempos) > $max_guardar) $tempos = array_slice($tempos, -$max_guardar);

            $normais = 0;
            $isentas = 0;
            foreach ($tempos as $t) {
                if ($t > 0) $normais++; else $isentas++;
            }
            $estourou = ($normais > $cfg['qtd_max'])
                     || (($normais + $isentas) > $cfg['qtd_max'] + $extra);

            $bloqueado = false;
            if ($bloq !== 0) {                                 // já estava bloqueado (a isenção não anula bloqueio)
                $bloqueado = true;
                if ($cfg['renovar_bloqueio'] && $estourou) $bloq = $agora + $bloqueio_ms;
            } elseif ($estourou) {
                $bloq      = $agora + $bloqueio_ms;
                $bloqueado = true;
                $log[]     = [$chave, 'bloqueado'];
            }
            $restante_ms      = $bloq - $agora;
            $entradas[$chave] = [$bloq, $tempos];
            $acao             = $bloqueado ? '429' : 'passa';

            // --- Serializa respeitando o limite (descarta os mais antigos, nunca estoura) ---
            $linhas = [];
            $total  = 0;
            foreach ($entradas as $k => $e) {
                $l = $k . '|' . $e[0] . '|' . implode(',', $e[1]);
                $linhas[$k] = $l;
                $total += strlen($l) + 1;
            }
            if ($total > $cap) {
                foreach ($linhas as $k => $l) {                // 1º os não bloqueados mais antigos
                    if ($total <= $cap) break;
                    if ($k === $chave || $entradas[$k][0] !== 0) continue;
                    $total -= strlen($l) + 1;
                    unset($linhas[$k]);
                }
                foreach ($linhas as $k => $l) {                // depois, se preciso, os bloqueados mais antigos
                    if ($total <= $cap) break;
                    if ($k === $chave) continue;
                    $total -= strlen($l) + 1;
                    unset($linhas[$k]);
                }
            }
            $saida = implode("\n", $linhas);
            if (strlen($saida) <= $cap) {
                shmop_write($shm, sprintf('%08d', strlen($saida)) . $saida, 0);
            }
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }

        // --- Log de bloqueios/desbloqueios (fora do lock) ---
        if ($log && $cfg['caminho_log']) {
            $tamanho_log = @filesize($cfg['caminho_log']);
            if ($tamanho_log === false || $tamanho_log < $cfg['log_max_bytes']) {
                $texto = '';
                $data  = date('d/M/Y H:i:s');
                foreach ($log as $ev) {
                    $texto .= $data . ' - ' . $rotulo($ev[0]) . ' - ' . $ev[1] . PHP_EOL;
                }
                @file_put_contents($cfg['caminho_log'], $texto, FILE_APPEND | LOCK_EX);
            }
        }

        return ['acao' => $acao, 'restante_ms' => $restante_ms];
    };

    // ===== Fluxo principal =====
    if (!function_exists('shmop_open')) {
        $registrar_falha('extensão shmop não está instalada/ativada: proteção desligada');
        return;
    }

    $res = null;
    try {
        // 1) IP do cliente
        $ip = $_SERVER['REMOTE_ADDR'] ?? '';
        if ($cfg['proxies_confiaveis']
            && in_array($ip, $cfg['proxies_confiaveis'], true)
            && !empty($_SERVER[$cfg['header_ip_real']])) {
            $candidato = trim(explode(',', $_SERVER[$cfg['header_ip_real']])[0]);
            if (filter_var($candidato, FILTER_VALIDATE_IP)) {
                $ip = $candidato;
            }
        }
        if (!filter_var($ip, FILTER_VALIDATE_IP)) return;          // CLI ou IP inválido: não limita
        if (in_array($ip, $cfg['ips_liberados'], true)) return;    // whitelist manual

        $bin = inet_pton($ip);
        if ($bin === false) return;
        // IPv6 "mapeado" de IPv4 (::ffff:a.b.c.d) vira IPv4 normal
        if (strlen($bin) === 16 && substr($bin, 0, 12) === "\0\0\0\0\0\0\0\0\0\0\xff\xff") {
            $bin = substr($bin, 12);
        }

        // 2) Googlebot / Bingbot (faixas oficiais): nunca pontuam
        if ($cfg['listas_bots'] && $eh_bot($bin, $obter_bots())) return;

        // 3) Chave: IPv4 = o próprio IP; IPv6 = prefixo /64 (o atacante controla o /64 inteiro)
        $chave = (strlen($bin) === 4) ? inet_ntop($bin) : 'v6:' . bin2hex(substr($bin, 0, 8));

        // 4) Contagem
        $excecao = $cfg['excecao_barra'] && $redirect_barra();
        $res = $nucleo($chave, $excecao);
    } catch (\Throwable $e) {
        // Qualquer erro inesperado: não derruba a página (fail open), mas deixa rastro no log
        $registrar_falha('exceção ' . get_class($e) . ': ' . $e->getMessage()
            . ' (' . basename($e->getFile()) . ':' . $e->getLine() . ')');
        return;
    }

    // 5) Resposta
    if ($res['acao'] === '429') {
        http_response_code(429);
        header('Retry-After: ' . max(1, (int) ceil($res['restante_ms'] / 1000)));
        header('Content-Type: text/plain; charset=utf-8');
        header('Cache-Control: no-store');
        echo "Too Many Requests\n";
        exit;
    }
})();
