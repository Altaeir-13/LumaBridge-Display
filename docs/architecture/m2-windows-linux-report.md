# Relatório Técnico e de Qualificação `M2` — Primeiro Fluxo Completo `Windows → Linux` (Extensão Real em LAN)

> **Status da Milestone `M2`:** **`M2_COMPLETE = True`** (`9/9` etapas físicas e administrativas **`CERTIFIED_VALID`** sobre a árvore qualificada `5a9ffb4e5d22b17d84722b4d0fdca02c426d5168`, integrada em `origin/dev` via [PR #51](https://github.com/Altaeir-13/LumaBridge-Display/pull/51) / merge commit `8dadfc7178835d60f1b1c6da7212e63bb8c176f9` com equivalência exata de árvore Git `96ab3b982e785f9671b4b9a5bc65efed04cb9158`).
> **Escopo de Hardware & Estado Normativo Preservado:** A qualificação física Linux foi executada em **Intel iGPU (`VA-API`)** via *download* de superfície VA-API → `BGRA32` + apresentação SDL2; **AMD `VA-API`** e apresentação ***zero-copy* `DMA-BUF`** **não** foram qualificados fisicamente. `ADR-0004` permanece `Accepted`, `ADR-0005` permanece `Proposed`, `LBWP` (`wire-protocol-v1.md`) permanece `Draft / v1.0-rc`, armazenamento seguro nativo permanece **não qualificado**, assinatura EV/WHQL de produção permanece **não qualificada**, combinações de hardware não testadas permanecem **não qualificadas**, e auditoria criptográfica externa independente permanece **pendente**. Conectividade USB-C futura segue rastreada na [Issue #52](https://github.com/Altaeir-13/LumaBridge-Display/issues/52).

---

## 1. Arquitetura Entregue

### 1.1 Núcleo, Segurança Operacional e Ponte FFI Aditiva (`core/`)
- **Configuração persistente validada (`core/crates/lumabridge-core/src/config.rs`):** `RuntimeSessionConfig` com serialização/desserialização determinística `key=value`, rejeição de chaves desconhecidas/duplicadas e validação de faixa (resolução `320×240`..`7680×4320`, `1`..`240 FPS`, `1`..`150 Mbps`, modo de transporte, duração de janela de pareamento).
- **Metodologia honesta de telemetria (`core/crates/lumabridge-core/src/{telemetry.rs,node.rs}`):** todos os estágios registram explicitamente `MeasurementOrigin` (`measured`, `estimated`, `synthetic`, `unavailable`), nunca preenchendo zeros sintéticos em ausência de captura/apresentação real e condicionando o estágio `network` ao circuito real `ClockSync`:

| Origem (`MeasurementOrigin`) | Semântica | Onde se aplica na `M2` |
|---|---|---|
| `measured` | Medição direta em relógio monotônico local ou RTT `ClockSync` real | `encode` (NVENC D3D11), `decode` (MFT / VA-API / FFmpeg), `clock_sync_origin` |
| `estimated` | Derivação entre pares com compensação de offset via `ClockSyncPing`/`ClockSyncPong` (`clock_sync_samples >= 1`) | `network` (quando há amostra `ClockSync` válida) e `end_to_end` |
| `synthetic` | Execução explícita de estímulo/gerador sintético (`lumabridge_node` em CI) | `lumabridge_node` com `set_media_origin_synthetic(true)` no runner sintético; no receptor nativo `lumabridge-linux-receiver`, `decode` via `lb_node_receiver_record_timing` permanece `"measured"` (decodificador real FFmpeg/VA-API) |
| `unavailable` | Estágio ausente no ambiente (`samples: 0`, percentis `null` em JSON; nunca `0` medido) | `capture` sem `IddCx` no selftest, `present` em modo `headless`, e `end_to_end` enquanto qualquer um dos 5 estágios estiver ausente |

- **Higiene e entrada protegida do PIN (`windows/host/{main.cpp,M2LanStreamer.cpp}`, `linux/receiver/src/main.cpp`, `core/crates/lumabridge-core/src/bin/lumabridge_node.rs`):**
  - Fluxo interativo padrão no host Windows solicita o PIN no console com eco desabilitado (`GetConsoleMode`/`SetConsoleMode` limpando `ENABLE_ECHO_INPUT` com guarda RAII de restauração), suportando alternativamente `--lan-pin-stdin` (Windows) e `--pin-stdin` (`lumabridge_node`).
  - O uso legado `--lan-pin` (Windows) e `--pin` (`lumabridge_node`) emite aviso explícito de depreciação/exposição em processo e foi removido dos comandos normais de uso em produção; credenciais sintéticas de CI usam flags/arquivos separados (`--ci-synthetic-pin` e `--rendezvous-in`).
  - Memória contendo o PIN é zerada imediatamente após consumo (`SecureZeroMemory` em C++ e `zeroize::Zeroize` em Rust), e `--endpoint-out` escreve registro atômico (`pair_addr|op_addr|device_id_hex|pin` com criação temporária, `fsync`/`flush` + `rename`) em modo `0600` (`OpenOptionsExt::mode(0o600)` / POSIX `open(..., S_IRUSR | S_IWUSR)`).
- **Consentimento explícito na fronteira FFI e janela monotônica de PIN (`core/crates/lumabridge-ffi/src/node_ffi.rs`, `windows/host/M2LanStreamer.{h,cpp}`, `linux/receiver/src/{Config.h,Config.cpp,main.cpp}`):**
  - `LbHostConnectConfig` e `LbReceiverStartConfig` exigem `approval_cb: LbPairingApprovalCallback` não nulo (`LbStatus::InvalidArgument` caso ausente). `invoke_ffi_pairing_approval` executa sob `tokio::task::block_in_place` e falha fechado (`HumanApprovalDecision::Reject`) salvo retorno `LbStatus::Ok`, `LbAbiHeader` válido, `approved == 1`, `reserved0 == [0, 0]`, correspondência exata de `pairing_attempt_id` e `peer_device_id_hex`, e `granted_base_perms` não vazio (`LB_PERM_EXTEND_DISPLAY`).
  - Nos caminhos LAN reais, `M2LanStreamer::Start` vincula `PromptLocalHostPairingApproval` (`_isatty`, prompt `[y/N]`, `timeout_ms = 60000`) e o receptor Linux vincula `PromptLocalReceiverPairingApproval` (`::isatty`, prompt `[y/N]`). Aprovação automática é restrita a `--ci-auto-approve-pairing` (rejeitada em arquivos `.conf`) e `SelftestOnlyLoopbackApprovalCallback` (vinculado ao `device_id_hex` local no selftest).
  - `lb_node_receiver_start` e `lumabridge_node` utilizam `Instant::now()` para abertura (`open_with_new_pin(&mut rng, 0)`), contagem de tentativas (`remaining_attempts`) e confirmação monotônica (`now_mono_ms`), mantendo `now_unix_secs()` restrito a certificados X.509 e metadados de auditoria.
- **ABI FFI ao vivo aditiva (`core/crates/lumabridge-ffi/src/node_ffi.rs`, `core/crates/lumabridge-ffi/include/lumabridge_ffi.h`):**
  - Mantidos integralmente todos os `13` exports `lb_core_*` da `M1.1` e os `6` exports iniciais `lb_node_*` da `M1.5`;
  - Adicionados `12` novos exports `lb_node_host_*` e `lb_node_receiver_*` (`31` exports verificados por `DUMPBIN` em `lumabridge_ffi.dll`): `lb_node_host_connect`, `lb_node_host_submit_h264`, `lb_node_host_send_protected_blank`, `lb_node_host_get_telemetry`, `lb_node_host_close`, `lb_node_receiver_start`, `lb_node_receiver_get_endpoints`, `lb_node_receiver_poll_event`, `lb_node_receiver_record_timing`, `lb_node_receiver_get_telemetry`, `lb_node_receiver_export_telemetry_json`, `lb_node_receiver_stop`, com envio periódico (`1 s`) de `ClockSyncPing` em `lb_node_receiver_start` e sem alteração da ABI C `#[repr(C)]`.
  - Zero novas dependências externas adicionadas a `core/Cargo.lock` (todas as compilações executam com `--locked`).
- **Executável auxiliar (`core/crates/lumabridge-core/src/bin/lumabridge_node.rs`):** modo `--h264-annexb-file`, `--op-connect`, `--rendezvous-in`, `--send-blank-end`, `--pin-stdin`, `--ci-synthetic-pin`, tolerância inicial `not_before` (`startup_now.saturating_sub(300)` / TTL `7_200 s`) contra clock skew e `ClockSyncPing`/`try_recv_feedback` no receptor.

### 1.2 Emissor Host Windows (`windows/host/`)
- **Interfaces de pipeline (`windows/host/HostVideoPipeline.h`):** abstração limpa `IVideoFrameSource` e `IVideoEncoder` (`NvencVideoEncoderAdapter`) desacoplando fonte de quadros D3D11 compartilhada (zero readback CPU no caminho GPU) do encoder e do adaptador LAN.
- **Reconfiguração dinâmica de bitrate e IDR (`windows/host/NvencH264Encoder.{h,cpp}`):** implementação de `UpdateDynamicBitrate` via `nvEncReconfigureEncoder` com staging atômico de `nextEncodeConfig` / `nextInitParams` (só comita estado ativo após `NV_ENC_SUCCESS`) e `RequestIdr()` acoplado ao feedback `force_idr_requested` do protocolo.
- **Streamer LAN ao vivo (`windows/host/M2LanStreamer.{h,cpp}`, `windows/host/main.cpp`):** CLI com `--lan-remote`, `--lan-pair-port`, `--lan-op-port`, entrada interativa sem eco ou `--lan-pin-stdin` (`--lan-pin` mantido apenas com aviso de segurança/depreciação), `--lan-peer-id`, `--lan-transport`, `--lan-config`, `--m2-nvenc-loopback-selftest`; teardown limpo em erros iniciais; binário padrão `lumabridge-host.exe` permanece isolado sem dependência de `lumabridge_ffi.dll` (verificado por `DUMPBIN`).

### 1.3 Receptor Nativo Linux C++20 (`linux/receiver/`)
- **Build CMake C++20 (`linux/receiver/CMakeLists.txt`):** detecção automática de `PkgConfig` para `libavcodec`, `libavutil`, `libswscale`, `sdl2`, `SDL2_ttf` (opcional para texto no overlay `BRIDGE_TERMINAL`), com `-Wall -Wextra -Werror`.
- **Configuração e CLI (`linux/receiver/src/Config.{h,cpp}`, `linux/receiver/src/main.cpp`):** leitura/escrita compatível com `RuntimeSessionConfig` do núcleo, escrita atômica de `--endpoint-out` em modo `0600` (`pipe-delimited`: `pair_addr|op_addr|device_id_hex|pin`), `SecureScrub` sobre buffers transitórios de PIN e registro fiel de `presUs = 0` (`unavailable`) sem apresentação gráfica ativa.
- **Decodificador H.264 VA-API (`linux/receiver/src/VaapiH264Decoder.{h,cpp}`):** inicialização DRM render node (`/dev/dri/renderD*` ou `--vaapi-device`), `GetVaapiHwFormat` retornando `AV_PIX_FMT_NONE` quando `--allow-sw-fallback` não foi autorizado (proibindo fallback silencioso para software por política `ADR-0005` / `M2`), download de superfície VA-API para apresentação e conversão `BGRA32` com guarda de bounds `INT_MAX` / `sws_scale`.
- **Apresentação Wayland / X11 & Overlay `BRIDGE_TERMINAL` (`linux/receiver/src/DisplayRenderer.{h,cpp}`):** backend SDL2 nativo com seleção `wayland` / `x11` automática (`WAYLAND_DISPLAY` / `DISPLAY` / `XDG_SESSION_TYPE`) ou `--video-backend`, tela cheia com `ProtectedBlank`, atalho `F12` para overlay diagnóstico `BRIDGE_TERMINAL` livre de pixels/chaves e saída limpa via `Esc` / `Ctrl+Shift+Q`.
- **Testes unitários C++ (`linux/receiver/tests/receiver_tests.cpp`):** executados diretamente pelo binário `lumabridge-linux-receiver-tests` com checagens incondicionais `LB_TEST_CHECK` (funcionais em `Release` com `-DNDEBUG`) cobrindo configuração persistente, parsing de argumentos, limites inválidos e lifecycle.

---

## 2. Achados da Revisão Adversarial e Reauditoria Pós-Externo

- **Campanha M2 inicial (2 rodadas — `12` achados da Rodada 1 resolvidos -> `APPROVE` na Rodada 2):** endurecimento de `receiver_tests.cpp` (`LB_TEST_CHECK` + path por PID), validação JSON C++/Rust, clock monotônico SPAKE2, limites ABI FFI, `tokio::time::interval(8 ms)`, proibição de SW fallback silencioso no VA-API, cleanup em `main.cpp`, wrap de `gopId`, `0600` em `--endpoint-out` e documentação de `--lan-peer-id`.
- **Correções pós-revisão externa (propagadas de `#41 -> #43 -> #44` + endurecimento M2):**
  1. Eliminação do PIN padrão em `lumabridge_node.rs`, criação de `--pin-stdin`, `--ci-synthetic-pin`, prompt interativo sem eco no Windows (`ENABLE_ECHO_INPUT` desabilitado) + `--lan-pin-stdin`, aviso explícito em `--lan-pin`/`--pin` e scrubbing `SecureZeroMemory`/`Zeroize`.
  2. `MeasurementOrigin` (`measured`/`estimated`/`synthetic`/`unavailable`) nos 5 estágios + `end_to_end`, fim da fabricação de `capture=0` / `present=50`, e inclusão de `clock_sync_samples` / `clock_sync_origin` com envio periódico de `ClockSyncPing` no receptor FFI.
  3. Correções propagadas de transporte (`PR #43`: `UdpImpairmentProxy` ordenado em `BinaryHeap`, `CubicConfig::initial_window(128 KiB)`, `packet_threshold=6`, pacing por quadro no emissor e amostragem janelada de perda sincronizada ao cooldown do `BitrateAdvisor`) e clock-skew (`PR #44`: `not_before - 300 s`, TTL `7200 s`, `now_unix()` dinâmico).

---

## 3. Evidências Experimentais Observadas (Físicas vs. CI vs. Inferências)

### 3.1 Evidência Física Confirmada em LAN (`0f8bfc6d`, Wi-Fi 6 `Windows 11 → Arch Linux`, Wayland + VA-API)

Executada sobre a baseline integrada `0f8bfc6d198d72d19b1f074b31d579ec64557e6b` (PR `#48` integrado, 5/5 gates CI pós-merge aprovados), com driver `LumaBridgeIddDriver` (`ROOT\DISPLAY\0000`, `Status=OK`, `CM_PROB_NONE`, transporte GPU `GpuSharedNtHandle`, sem fallback CPU) e receptor Linux nativo com decodificação VA-API em hardware (`CPU fallback: False`, `Decode errors: 0`):

| Métrica | Teste Funcional 15s (`m2-20261202T231241Z-2616`) | Teste Sustentado 60s (`m2-20261202T231942Z-31358`) | Origem / Classificação |
|---|---|---|---|
| **Status do Gate** | `M2_FUNCTIONAL_SMOKE=PASS` (`OverallExitOk=True`, `Host ExitCode=0`) | `M2_SUSTAINED_60S=PASS` (`OverallExitOk=True`, `Host ExitCode=0`) | Evidência física |
| **Capturados / Codificados / Entregues** | `876` / `876` / `876` | `3521` / `3521` / `3521` | Evidência física |
| **Decodificados (Receptor Linux)** | `846` (divergência `30`) | `3506` (divergência `15`, eficiência `99,574%`) | Evidência física |
| **FPS NVENC / FPS DXGI** | `58,3938` / `60,0089` | `58,7055` / `60,0007` | Evidência física |
| **NVENC P95 / Decode P95 / Present P95** | `13557 us` (NVENC P95; Linux P95 não registrado) | `14624 us` / `15540 us` / `4362 us` (`3505` amostras) | Evidência física |
| **RTT (`ClockSync`) / Amostras** | — | `18076 us` / `60` amostras | Evidência física |
| **Erros / Drops Core / Drops NVENC / Fallback** | `0` / `0` / `0` / `False` | `0` / `0` / `0` / `False` | Evidência física |
| **`ProtectedBlank`s** | — | `1` | Evidência física |

> **Nota sobre execução prévia sem estímulo (`m2-20261202T230314Z-17504`):** sem janela ativa gerando apresentações DXGI no monitor virtual estendido, o host conectou por `15 s` com `0` quadros capturados (`OverallExitOk=False`), motivando o modo `-Mode Qualification` com estímulo DXGI obrigatório no harness Windows.

### 3.2 Diagnóstico das Deficiências Comprovadas e Análise de Trade-off de Fila (`M2` Hardening)

| Deficiência Observada | Causa-Raiz Comprovada (Reprodução Determinística) | Correção Implementada |
|---|---|---|
| **Divergência `frames_delivered` vs `frames_decoded` (`876→846`, `3521→3506`)** | (1) `push_rx_event` (`node_ffi.rs`) evictava silenciosamente a frente de `VecDeque` (`LB_MAX_RX_BUFFERED_EVENTS=8`) sem contadores, podendo descartar o IDR; (2) `VaapiH264Decoder::DecodePacket` descartava pacotes em `AVERROR(EAGAIN)` sem drenar/reenviar, e `main.cpp` não executava `DrainEndOfStream`; (3) drenagem de `SessionClose` em `node_ffi.rs` não aguardava espaço na fila FFI. | Instrumentação completa via `LbReceiverQueueMetrics` / `ReceiverQueueTelemetry`; política preservadora de cadeia H.264 (evicta GOP antigo apenas antes de keyframe mais novo; caso contrário tail-drop do P-frame + `ForceIdr`); retry de `AVERROR(EAGAIN)` + `ExecuteEndOfStreamDrain` (com `DrainState`, `residualPacketsAfterDrain` e `UnresolvedPendingPackets()`, preservando pendências em falha/resíduos); espera limitada de drenagem em `SessionClose`. |
| **3506 `frames_decoded` vs 3505 amostras** | `lb_node_receiver_record_timing` usava canal `timing_tx` descartado ao encerrar a tarefa Tokio; amostras pós-`SessionClose` eram perdidas; `present_us=0` era tratado como indisponível; `main.cpp` registrava 1 amostra por pacote, não por quadro. | `RxDecodePresentAccumulator` sincronizado sob o mutex da fila FFI, novo export `lb_node_receiver_record_frame_timing(..., present_measured)` e registro por quadro apresentado. |
| **Telemetria de latência desonesta** | Estágios `Unavailable` serializavam `0` em vez de `null`; `record_rx_transport_latencies` preenchia `end_to_end` incompleto; `poll_media_event` saturava `delta.max(0)` quando `lanStartQpc` precedia `session` `Instant::now()` (12s de pareamento). | `StagePercentiles` e `clock_sync_rtt_us` usam `Option<u64>` (`null` em JSON quando ausentes); `end_to_end` permanece `unavailable`/`null` sem os 5 estágios; timestamps do host alinhados a `SESSION_CLOCK_BASE_OFFSET_US`; deltas fora de `0..=10s` rejeitados em `network_estimate_rejected_samples` (nunca `RTT/2`). |
| **Semântica de segurança `ProtectedBlank`** | `ProtectedBlank` não limpava buffers internos do decoder, não diferenciava aceitação de keyframe da produção da primeira imagem válida, nem bloqueava P-frames órfãos até recuperação visual efetiva. | `FlushForProtectedBlank()` descarta buffers internos (`avcodec_flush_buffers`, `DrainState::DiscardedForProtectedBlank`), `ProtectedBlankRecoveryController` distingue `BlankAwaitingKeyframe` de `BlankKeyframeAcceptedAwaitingImage` (sem deadlock quando há buffering e com reset em perda de GOP), e `DrainEndOfStream` permanece bloqueado até produção de imagem pós-blank. |

**Análise de Capacidade da Fila FFI (`LB_MAX_RX_BUFFERED_EVENTS = 8` — mantida sem ampliação arbitrária):**
- **Capacidade por contagem de eventos:** `LB_MAX_RX_BUFFERED_EVENTS = 8` é um teto estrutural de **8 quadros de vídeo** na fila FFI (correspondente à **duração nominal equivalente a 8 frames a 60 FPS**, i.e., `~133,3 ms` de cadência média nominal, não constituindo limite temporal determinístico de latência ponta a ponta).
- **Throughput e Memória (estimativa indicativa vs. limite superior):** em taxa média nominal de `15 Mbps` a `60 fps`, um quadro H.264 médio tem ordem de grandeza indicativa de `~31,25 KB` (`~250 KB` para 8 quadros médios na heap Rust). Esses valores médios **não** constituem limite superior garantido de memória: picos de IDR ou quadros de alta complexidade são limitados exclusivamente pelo teto máximo de payload por quadro (`8 ×` limite máximo de quadro).
- **Backpressure e Preservação H.264:** em vez de ampliar o buffer para mascarar lentidão de decodificação/apresentação, o estouro é contabilizado (`events_dropped_overflow` / `events_dropped_gop_recovery`), preserva quadros de referência (evictando apenas GOPs superados antes de um IDR mais novo ou realizando tail-drop do P-frame ativo) e aciona `MediaFeedback` (`ForceIdr`) para recuperação limpa do próximo GOP.

### 3.3 Loopback Real com Hardware GPU **NVIDIA GeForce RTX 3060 Ti** (`lumabridge-host-ffi-poc.exe --m2-nvenc-loopback-selftest`)

> **Distinção Temporal:** O trecho JSON abaixo registra uma execução física local de **baseline anterior ao endurecimento de telemetria do PR #49** (onde estágios `Unavailable` ainda serializavam `0` e `end_to_end` era preenchido como `"estimated"`). No **HEAD atual do PR #49**, o mesmo autoteste (`--m2-nvenc-loopback-selftest`) foi reexecutado e verificou `encoded=60 rx_delivered=60 decoded=60 idr=2 reconf_bps=8000000 blank=1 leaked_bufs=0`, com `capture`, `network`, `present` e `end_to_end` serializando `p50/p95/p99: null` quando indisponíveis/incompletos e `ffi_queue` reportando `events_produced=61`, `events_consumed=61`, `events_pending_at_shutdown=0`.

- **Saída direta histórica (pré-PR #49):**
  `[M2-NVENC-SELFTEST] PASS encoded=60 rx_delivered=60 decoded=60 idr=2 reconf_bps=8000000 blank=1 enc_avg_us=5231 enc_p95_us=5181 dec_avg_us=3051 leaked_bufs=0`
- **Telemetria histórica pré-PR #49 (preservada para rastreabilidade):**

```json
{
  "transport_mode": "QuicDatagram",
  "frames_sent": 0,
  "frames_delivered": 60,
  "dropped_frames": 0,
  "idr_requests": 0,
  "protected_blanks": 1,
  "unauthorized_input_drops": 0,
  "clock_sync_rtt_us": 30819,
  "clock_sync_samples": 2,
  "clock_sync_origin": "measured",
  "timestamp_measurement_errors": 0,
  "stages_us": {
    "capture": { "origin": "unavailable", "samples": 0, "p50": 0, "p95": 0, "p99": 0 },
    "encode": { "origin": "measured", "samples": 60, "p50": 4455, "p95": 5181, "p99": 11100 },
    "network": { "origin": "estimated", "samples": 60, "p50": 6763, "p95": 8312, "p99": 11443 },
    "decode": { "origin": "measured", "samples": 60, "p50": 259, "p95": 3932, "p99": 4108 },
    "present": { "origin": "unavailable", "samples": 0, "p50": 0, "p95": 0, "p99": 0 },
    "end_to_end": { "origin": "estimated", "samples": 60, "p50": 11176, "p95": 11661, "p99": 22543 }
  }
}
```

> **Nota sobre o loopback NVENC:** este autoteste exerce estímulo D3D11 NV12, encoding real NVENC (`60` quadros, `2` IDRs), reconfiguração dinâmica em voo para `8.000.000 bps`, transporte QUIC autenticado com `ProtectedBlank`, decodificação MFT no Windows (`60` quadros), `ClockSync` real (`clock_sync_samples = 2`, `clock_sync_rtt_us = 30819`, `clock_sync_origin = "measured"`) e contagem de vazamento FFI (`leaked_bufs = 0`) na mesma máquina. Como não há monitor virtual `IddCx` montado nem swapchain físico acoplado nesse autoteste, os estágios `capture` e `present` reportam explicitamente `"origin": "unavailable"` (`samples: 0`) em vez de zeros simulados, e `network` / `end_to_end` figuram como `"estimated"`.

### 3.4 Cobertura Automatizada Local & CI Remoto (HEAD Atual do PR #49)
- **Rust Workspace (`core/`):** `cargo fmt --all --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `lumabridge-core` (`10` unit + `8` integração `m1_5`), `lumabridge-ffi` (`11` unit + `6` `receiver_accounting_and_telemetry_tests` + `9` `receiver_lifecycle_regression_tests`), `lumabridge-protocol`, `lumabridge-security`, `lumabridge-transport`, `cargo deny --locked`, e cross-build Android ARM64 (`cargo ndk -t arm64-v8a -P 29` para `protocol`/`security`/`transport`/`core` e `ffi --features uniffi`) verdes.
- **FFI PoC Windows (`Invoke-LumaBridgeFfiPocCi.ps1`):** `cbindgen` sem drift, `LumaBridgeFfiCCompat.c` (C11) + `LumaBridgeFfiHarness.cpp` (C++20) em Debug e Release (`12` testes nativos C11/C++20 aprovados), `33` exports verificados em `lumabridge_ffi.dll` e isolamento mantido para `lumabridge-host.exe` padrão.
- **Receptor Linux C++20 CI (`.github/workflows/ci-m2-linux-receiver.yml`):** build CMake Release com `-Wall -Wextra -Werror`, execução obrigatória e sem skips do binário unitário `lumabridge-linux-receiver-tests --require-all-tests` (`10/10` com fixtures H.264 determinísticas *zerolatency* e *buffered* `-bf 2` geradas via `ffmpeg`, cobrindo `DrainState`, `EAGAIN` no EOF, resíduos pós-drenagem e recuperação pós-`ProtectedBlank`) e **smoke test de integração em renderização por software (`Xvfb`)** com dois processos transmitindo **`30` quadros por modalidade (`quic-datagram` e `tcp-tls`) a `30 fps` de cadência** (`lumabridge_node` → `lumabridge-linux-receiver` sob `Xvfb 1920x1080x24` com `--allow-sw-fallback --ci-auto-approve-pairing`), exigindo **`frames_decoded >= 20`**, `decode_errors == 0`, `decoder_drain_failures == 0`, `decoder_unresolved_pending_packets == 0`, `protected_blanks_rendered >= 1`, **`core_telemetry.frames_delivered >= 25`** e `core_telemetry.protected_blanks >= 1`.
  - **Distinção de Carga e Registro de Intermitências CI Anteriores:** o smoke E2E a `30 fps` em `Xvfb` reflete exclusivamente o orçamento de CPU do renderizador em software sem GPU (`~16 ms/quadro` de decode SW + Xvfb present), não substituindo a qualificação física `60 fps` em `VA-API` (`M2_SUSTAINED_60S=PASS`) nem os testes determinísticos de pressão de rajada a `60 fps` sobre `LB_MAX_RX_BUFFERED_EVENTS = 8` (`ffi_queue_60fps_burst_pressure_gop_drop_and_idr_recovery`). No histórico do PR #49, o run `47001147352` falhou antes desse ajuste de cadência (`frames_decoded=9` com `60 fps` sobre Xvfb SW), e o run `47002773779` apresentou colisão transitória de porta efêmera (`udp p+1: AddrInUse`) em `fixed_port_second_port_collision_releases_first_socket_quic_and_tcp`, aprovando na reexecução sem alteração de código.

---

## 4. Campanha Física Final, Integração e Encerramento (`M2_COMPLETE = True`)

### 4.1 Identidade Integrada e Artefatos Qualificados
- **Commit qualificado fisicamente (`PR #51` HEAD):** `5a9ffb4e5d22b17d84722b4d0fdca02c426d5168`
- **Commit de integração em `origin/dev` (merge commit do PR #51):** `8dadfc7178835d60f1b1c6da7212e63bb8c176f9`
- **Equivalência exata de árvore Git:** `5a9ffb4^{tree} == 8dadfc7^{tree} == 96ab3b982e785f9671b4b9a5bc65efed04cb9158` (`git diff 5a9ffb4..8dadfc7` vazio), preservando integralmente a validade das etapas físicas `01–08`.
- **Binários Windows Release (`win-5a9ffb4`):**
  - `lumabridge-host-ffi-poc.exe`: SHA-256 `ca4a4b551ac8a38d9ceda74eedd9de10e8bbc6a1f2c1e6345ca10017553608c0`
  - `lumabridge_ffi.dll`: SHA-256 `6f94232b6f8ce0ca8be4bf863c6e8cc0efdd818b3abcb6e5557fb20787d1d3e0`
- **Snapshot original do driver (`m2-driver-snapshot-initial.json`):** SHA-256 `3F92D510C2E2AF4B8E9F9347F592DC5FA4B7FB56D454F0BA9AA78468AAA747FD` (preservado inalterado).
- **CI pós-merge em `dev` (`8dadfc7178835d60f1b1c6da7212e63bb8c176f9`):**
  - `Linux Repository Hygiene & Governance`: run [`48135913546`](https://github.com/Altaeir-13/LumaBridge-Display/actions/runs/48135913546) (`success`)
  - `Windows Non-Admin CI`: run [`48135913389`](https://github.com/Altaeir-13/LumaBridge-Display/actions/runs/48135913389) (`success`)
  - `M2 Linux Receiver & Real H264 E2E CI`: run [`48135913984`](https://github.com/Altaeir-13/LumaBridge-Display/actions/runs/48135913984) (`success`)
  - `M1.1 FFI & Cross-Target PoC CI` (Linux Rust/Android + Windows Rust/MSVC): run [`48135913441`](https://github.com/Altaeir-13/LumaBridge-Display/actions/runs/48135913441) (`success` — `5/5` gates pós-merge aprovados)

### 4.2 Matriz Completa de Certificação Física e Administrativa (`9/9 CERTIFIED_VALID`)

| Etapa | Correlation ID | Modalidade / Cenário | Enc / Dec / Pres (Quadros) | Resultado |
|---|---|---|---|---|
| `01-wifi-15s-reverify` | `m2-01wifi15s-u20261208142921t1` | Wi-Fi LAN 15s (Wayland + VA-API, NVENC GPU-only) | `902` / `900` / `900` | `CERTIFIED_VALID` |
| `02-wifi-60s-reverify` | `m2-02wifi60s-u20261208143000t1` | Wi-Fi LAN 60s sustentado (Wayland + VA-API) | `3549` / `3546` / `3546` | `CERTIFIED_VALID` |
| `03-eth-15s` | `m2-03eth15s-u20261208172905t1` | Ethernet RJ45 P2P `1 Gbps Full-Duplex` (`10.77.77.1` ↔ `10.77.77.2`, 15s) | `885` / `880` / `880` | `CERTIFIED_VALID` |
| `04-eth-60s` | `m2-04eth60s-u20261208172945t1` | Ethernet RJ45 P2P `1 Gbps Full-Duplex` (60s sustentado) | `3555` / `3553` / `3553` | `CERTIFIED_VALID` |
| `05-x11-60s` | `m2-05x1160s-u20261208180356t1` | Sessão X11 nativa (`Xorg :2 vt7`, VA-API, zero fallback SW, 60s) | `3556` / `3556` / `3556` | `CERTIFIED_VALID` |
| `06-netem-gop-recovery` | `m2-06netem60s-u20261208142755t1` | `tc netem` em `lb_ifb0` (`6ms/3ms/2%`), bitrate dinâmico + `ForceIdr` | `3567` / `2965` / `2965` | `CERTIFIED_VALID` |
| `07-disconnect-reconnect` | `m2-07disconn-u20261208152152t1-rc` | Queda UDP `42422` via `nftables` (`transport_timeout` > 8s) + reconexão | `849` / `847` / `847` | `CERTIFIED_VALID` |
| `08-active-protected-blank` | `m2-08blank30s-u20261208143124t1` | `ProtectedBlank` em sessão ativa + recuperação visual pós-blank por IDR | `1730` / `1615` / `1615` | `CERTIFIED_VALID` |
| `09-admin-rollback-verify` | `m2-09rollback-u20261208step09t3` | Rollback administrativo exato contra snapshot `3F92D510...` (`v3`) | `N/A` (Admin) | `CERTIFIED_VALID` |

### 4.3 Achados de Auditoria Independente e Limpeza Pós-Campanha
- **Expiração tardia de regra `firewalld` em `03-eth-15s` / `04-eth-60s` (achado não bloqueante):** regras pré-existentes de tentativas anteriores (`owns_pair=0`, TTL `300 s`) permaneceram ativas brevemente durante as execuções e expiraram integralmente, verificadas ausentes em inspeção `root` (`firewall-cmd --list-rich-rules`) e não privilegiada.
- **Renumeração volátil GDI em Windows no `Step 09` (`\\.\DISPLAY1` → `\\.\DISPLAY7`):** após múltiplos reinícios PnP na campanha, o Windows renumerou a saída física `NVIDIA GeForce RTX 3060 Ti` (`1920×1080`, primária, `ScreenCount=1`) para `\\.\DISPLAY7`. A verificação `03-Rollback-M2VirtualMonitor-v3.ps1` confirmou por `EnumDisplayDevices` que `LumaBridge Indirect Display Adapter` está desanexado (`Flags=0x0`), `NamedPipePresent=false`, `EnableVirtualMonitor=1`, `EnableFrameExtraction=0`, `PnpStatus=OK` (`ProblemCode=0`), `ExactRollbackVerified=true` e `FullRollbackComplete=true`.
- **Limpeza completa e revogação de credenciais (com preservação de credenciais não relacionadas):** tarefa `LumaBridge-M2-WatchQueue-Supervisor` removida; interface `Ethernet` restaurada a DHCP (`Wi-Fi` preservada); pacotes temporários X11 removidos e sessão nativa `Hyprland` (`Id=2`, Wayland) restaurada; regras `sudoers`, helper `/usr/local/libexec/lumabridge-m2-priv-helper`, `nftables`, `tc netem` e `lb_ifb0` removidos e verificados ausentes; chave SSH dedicada da campanha (`lumabridge-m2-orchestrator`) revogada no Linux (`~/.ssh/authorized_keys` contendo apenas a entrada da campanha, reduzida de `1 → 0` linhas em modo `0600`) e removida localmente (`~/.ssh/config` contendo apenas o bloco `Host lumabridge-linux`; `~/.ssh/known_hosts*` e demais credenciais/serviços do sistema preservados intactos) com rejeição confirmada (`rc=255`).
- **Escopo futuro não-M2:** suporte futuro a conectividade USB-C permanece registrado separadamente na [Issue #52](https://github.com/Altaeir-13/LumaBridge-Display/issues/52) (`M9 - Optimization and Release Candidate`).
