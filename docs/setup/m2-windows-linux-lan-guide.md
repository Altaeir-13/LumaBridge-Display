# Guia de Execução e Qualificação `M2` (`Windows 11 → Linux` em LAN)

> **Status Atual (`M2_COMPLETE = True`):** Todas as `9/9` etapas físicas e administrativas deste roteiro (Wi-Fi LAN, Ethernet RJ45 P2P `1 Gbps`, `Wayland/Hyprland` + `X11` nativo com **Intel iGPU VA-API** via download de superfície → `BGRA32`/SDL2, `tc netem`, desconexão/reconexão, `ProtectedBlank` em sessão ativa e rollback exato do driver) foram **qualificadas e integradas em `origin/dev`** (`8dadfc7178835d60f1b1c6da7212e63bb8c176f9`, árvore qualificada `5a9ffb4e5d22b17d84722b4d0fdca02c426d5168`). Consulte [`m2-windows-linux-report.md`](../architecture/m2-windows-linux-report.md) para os resultados completos. O procedimento abaixo é preservado como roteiro reproduzível de referência.

Este guia descreve como compilar, configurar e executar o primeiro fluxo completo ponta-a-ponta do **LumaBridge Display (`M2`)**: captura GPU no host **Windows 11** (`LumaBridgeIddDriver` + D3D11 compartilhado sem readback CPU + `NVENC H.264`), transporte autenticado (`SPAKE2` + `mTLS` `TLS 1.3` sobre `QUIC` ou `TCP+TLS`) e apresentação hardware **VA-API / Wayland / X11** no receptor **Arch Linux** (ou Linux compatível).

---

## 1. Requisitos de Ambiente

### 1.1 Receptor Linux (Arch Linux / Hyprland / Wayland / X11)

- Kernel Linux com driver Mesa / Intel / AMD VA-API funcional:
  ```bash
  sudo pacman -S --needed base-devel cmake ninja pkgconf ffmpeg sdl2 libva libva-utils
  vainfo
  ```
- Confirme no `vainfo` suporte a **`VAProfileH264High`** (`VAEntrypointVLD`).
- Toolchain Rust fixada (`1.100.0`) para compilar `liblumabridge_ffi.so`.

### 1.2 Emissor Windows 11 (Host GPU + IddCx)

- Windows 11 x64 com Visual Studio / Build Tools MSVC C++20, Rust `1.100.0` e driver NVIDIA atualizado com suporte NVENC (`H.264`).
- Para uso com monitor virtual real (`IddCx`): seguir [`windows-driver-development-setup`](./windows-idd-driver-packaging.md) e [`windows-idd-functional-validation.md`](./windows-idd-functional-validation.md).

---

## 2. Compilação

### 2.1 No Receptor Linux

```bash
cd core
cargo build --locked --release -p lumabridge-ffi -p lumabridge-core --bin lumabridge_node
cd ..

cmake -S linux/receiver -B build/linux-rx -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build/linux-rx
./build/linux-rx/lumabridge-linux-receiver-tests
```

### 2.2 No Host Windows 11

1. **Compilar a biblioteca FFI (`lumabridge_ffi.dll`):**

```powershell
cd core
cargo build --locked --release -p lumabridge-ffi
cd ..
```

2. **Compilar e validar o host FFI PoC (`lumabridge-host-ffi-poc.exe`) + testes C11/C++20:**

```powershell
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File scripts/ci/Invoke-LumaBridgeFfiPocCi.ps1 -RepoRoot . -SkipBenchmark -BuildRoot .\build\win-host
```

Validação local GPU RTX (D3D11 textura GPU → NVENC H.264 → QUIC/TLS 1.3 → Decode MF MFT + reconfiguração dinâmica de bitrate + `ProtectedBlank`, usando `SelftestOnlyLoopbackApprovalCallback` isolado ao autoteste):

```powershell
.\build\win-host\release\lumabridge-host-ffi-poc.exe --m2-nvenc-loopback-selftest
```

---

## 3. Configuração Persistente (`key=value`) e Execução em LAN

Exemplo de arquivo de configuração persistente do receptor (`/etc/xdg/lumabridge-rx.conf` ou local):

```ini
role=receiver
friendly_name=Arch-Hyprland-Display
transport=quic-datagram
bind_addr=0.0.0.0:0
width=1920
height=1080
fps=60
fullscreen=true
overlay=true
vsync=true
allow_sw_decode_fallback=false
mdns=true
```

> **Nota sobre `bind_addr`:** `lb_node_receiver_start` vincula tanto o listener de pareamento (`pair_srv`) quanto o listener operacional (`op_srv`) ao endereço informado em `bind_addr` / `--bind`. Por isso, utilize porta `0` (`0.0.0.0:0`) para que o SO atribua portas efêmeras distintas automaticamente (uma porta fixa não nula falha com `EADDRINUSE` / `LbStatus::Faulted`). Leia as portas atribuídas na linha `[LB-LINUX-RX] Ready ... pair=... op=...` ou via `--endpoint-out`.

### 3.1 Iniciar Receptor Linux (Wayland / X11 automático)

```bash
./build/linux-rx/lumabridge-linux-receiver --config ./lumabridge-rx.conf --json-report ./rx-telemetry.json
```

O receptor exibe no terminal o endereço de pareamento/sessão, um prefixo abreviado do `DeviceId` (com `...`) e o **PIN de 8 dígitos** de uso limitado (máximo 3 tentativas, janela monotônica independente do relógio de parede). Caso informe `--endpoint-out <arquivo>`, o arquivo gravado atomicamente com permissão `0600` (`open` com `S_IRUSR|S_IWUSR` + `fsync` + `rename`) contém um registro único delimitado por pipe (`pair_addr|op_addr|device_id_hex|pin`), expondo o **`device_id_hex` completo de 64 caracteres** para verificação/pinning sem exibir o PIN em argumentos de linha de comando.
- **Consentimento Bilateral Obrigatório em LAN Real (`TTY` interativo):** tanto o receptor Linux (`PromptLocalReceiverPairingApproval`) quanto o host Windows (`PromptLocalHostPairingApproval`) exigem entrada interativa no console (`[y/N]`) após exibição de `attempt`, `peer_id`, `fingerprint` e `untrusted_name` (falha fechada em `stdin` não interativo). A flag `--ci-auto-approve-pairing` é restrita exclusivamente a CI/autotestes sintéticos e **rejeitada** em arquivos `.conf`.
- Atalho **`F12`**: alterna o overlay diagnóstico **`BRIDGE_TERMINAL`** (sem expor pixels ou segredos).  
- Atalho **`Esc`** ou **`Ctrl+Shift+Q`**: encerra com segurança.
- Por política (`ADR-0005` / Roadmap `M2`), se o VA-API não inicializar, o receptor recusa iniciar decodificação por software a menos que `--allow-sw-fallback` seja explicitamente informado para diagnóstico.

### 3.2 Iniciar Emissor Host Windows 11 apontando para a LAN

**Modo de Qualificação Integrado (recomendado — estímulo DXGI obrigatório, resolução explícita, gates mínimos e correlação cruzada):**

```powershell
# Teste funcional de 15 s (min-frames=720, 1920x1080 @ 60 fps, DXGI VSync):
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/m2/Invoke-M2WindowsHostHarness.ps1 `
  -RemoteIp 192.168.18.13 -PairPort 42421 -Transport quic-datagram `
  -Mode Qualification -QualificationProfile 15s `
  -CorrelationId <CORR_ID> -PeerDeviceId <DEVICE_ID_HEX_64_CHARS> `
  -ArtifactManifestPath <PATH_TO_ARTIFACT_MANIFEST_JSON>

# Teste sustentado de 60 s (min-frames=2880, 1920x1080 @ 60 fps, DXGI VSync):
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/m2/Invoke-M2WindowsHostHarness.ps1 `
  -RemoteIp 192.168.18.13 -PairPort 42421 -Transport quic-datagram `
  -Mode Qualification -QualificationProfile 60s `
  -CorrelationId <CORR_ID> -PeerDeviceId <DEVICE_ID_HEX_64_CHARS> `
  -ArtifactManifestPath <PATH_TO_ARTIFACT_MANIFEST_JSON>
```

**Modo Normal (uso real sem estímulo artificial — captura apenas desktop/janelas reais):**

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/m2/Invoke-M2WindowsHostHarness.ps1 `
  -RemoteIp 192.168.18.13 -PairPort 42421 -Transport quic-datagram `
  -Mode Normal -DurationMs 60000 `
  -CorrelationId <CORR_ID> -PeerDeviceId <DEVICE_ID_HEX_64_CHARS>
```

**Invocação direta do binário host (TTY interativo bilateral — sem `--lan-pin-stdin`):**

```powershell
.\build\win-host\release\lumabridge-host-ffi-poc.exe `
  --transport gpu `
  --require-gpu-shared `
  --nvenc `
  --nvenc-bitrate-bps 15000000 `
  --lan-remote 192.168.1.50 `
  --lan-pair-port <PAIR_PORT> `
  --lan-op-port <OP_PORT> `
  --lan-peer-id <DEVICE_ID_HEX_64_CHARS> `
  --lan-transport quic-datagram
```

> - **Atenção sobre TTY interativo bilateral (`stdin`):** em caminhos LAN reais, `PromptLocalHostPairingApproval` (`windows/host/M2LanStreamer.cpp`) e `PromptLocalReceiverPairingApproval` (`linux/receiver/src/main.cpp`) exigem `stdin` conectado a um terminal interativo (`_isatty` / `isatty != 0`) para a confirmação `[y/N]` após conferência de `attempt`, `peer_id` e `fingerprint`. O uso de `--lan-pin-stdin` com pipe/redirecionamento torna `stdin` não-interativo e provoca rejeição fechada do pareamento no host Windows. Omita `--lan-pin-stdin` em LAN real para digitar o PIN no prompt sem eco (`ENABLE_ECHO_INPUT` desabilitado) mantendo o TTY ativo.
> - `--lan-peer-id` é recomendado sempre que o `device_id_hex` completo do receptor for obtido, adicionando pinning SPKI explícito junto ao pareamento SPAKE2.
> - `--lan-pin` está **depreciado** para uso normal e emite aviso de segurança por expor o PIN em argumentos de processo; em CI sintético, `lumabridge_node` separa explicitamente `--ci-synthetic-pin` e `--rendezvous-in`.

---

## 4. Roteiro de Aceite Físico em Duas Fases (`Windows 11 → Linux LAN`, 12 Etapas)

Execute todas as etapas abaixo em ambiente físico dedicado com ambas as máquinas conectadas à mesma LAN (este roteiro exigia `M2_COMPLETE = False` até a conclusão integral das fases abaixo, já atingida em `8dadfc71`). **Não** altere drivers, firewall, BCD, Secure Boot, `TestSigning` ou configuração administrativa de rede em estação não autorizada sem aprovação explícita.

### Fase A — Primeiro Teste Funcional em LAN Física (Etapas 1–6)

1. **Identificação de binários e commits:** registre `git rev-parse HEAD` no repositório, `rustc --version` e o hash SHA-256 dos executáveis/bibliotecas (`Get-FileHash -Algorithm SHA256` no Windows; `sha256sum` no Linux) em `lumabridge-host-ffi-poc.exe`, `lumabridge_ffi.dll`, `lumabridge-linux-receiver` e `liblumabridge_ffi.so`.
2. **Preflight Windows e Linux (somente leitura antes de alterações):**
   - No Linux: confirme kernel/GPU, grupo `video`/`render`, `timedatectl status` (NTP sincronizado) e portas UDP/TCP disponíveis (`ss -tulnp`).
   - No Windows: confirme adaptador GPU NVIDIA ativo (`nvidia-smi`), versão do sistema operacional (`winver`), sincronização horária (`w32tm /query /status`), perfil/estado de firewall atual (`Get-NetFirewallProfile`) e ausência de alterações não autorizadas em BCD/Secure Boot/`TestSigning` (`bcdedit /enum` / `Confirm-SecureBootUEFI`).
3. **Verificação nativa `VA-API`:** no receptor Linux, execute `vainfo` confirmando `VAProfileH264High` (`VAEntrypointVLD`) em `/dev/dri/renderD128` (ou `--vaapi-device`). Nas execuções físicas deste roteiro, **omita `--allow-sw-fallback`** para garantir falha fechada caso hardware decode não inicialize.
4. **Pareamento autenticado (`SPAKE2` + `mTLS`) com consentimento bilateral:** inicie `lumabridge-linux-receiver` em terminal interativo (`TTY`) com `--bind 0.0.0.0:0` (ou `--config` com `bind_addr=0.0.0.0:0`) e opcionalmente `--endpoint-out ./rdv.txt` (`0600`); leia `pair_addr`, `op_addr`, `device_id_hex` (64 hex chars) e `pin` apenas para digitação manual no prompt sem eco do host Windows (sem `--lan-pin-stdin`, preservando o TTY), e confirme `[y/N]` em ambos os terminais após conferir `attempt`, `peer_id` e `fingerprint`.
5. **Monitor virtual real (`IddCx`) em estação Windows autorizada:** seguindo [`windows-idd-driver-packaging.md`](./windows-idd-driver-packaging.md) e [`windows-idd-functional-validation.md`](./windows-idd-functional-validation.md), confirme o monitor virtual `1920×1080 @ 60 Hz` em Configurações de Vídeo, execute `lumabridge-host-ffi-poc.exe` com `--transport gpu --require-gpu-shared --nvenc`, e arraste uma janela real com movimento contínuo para a tela estendida.
6. **Teste sustentado `1080p60` (`Wayland/Hyprland` e `X11`):** execute por **`>= 60 s`** primeiro em sessão `Wayland` (ex.: `Hyprland`) e repita em sessão `X11`, alternando **`F12` (`BRIDGE_TERMINAL`)** e inspecionando `rx-telemetry.json`. Verifique `MeasurementOrigin` (`encode`, `decode` como `"measured"`, `clock_sync_origin: "measured"`, `network`/`end_to_end` como `"estimated"`), `p50`/`p95`/`p99` (`p95 <= 100 ms` esperado em Ethernet), CPU, GPU, RAM e VRAM.

### Fase B — Qualificação Completa (Etapas 7–12)

7. **Comparação por meio físico (`Ethernet` e `Wi-Fi` conforme disponíveis):** execute o ensaio de 60 s em cabo Ethernet e em Wi-Fi (5/6 GHz), arquivando `rx-telemetry.json` e métricas de interface em relatórios separados sem misturar resultados entre meios.
8. **Perda e jitter controlados no sentido Windows → Linux (`tc netem` L3 equivalente, com autorização administrativa):**
   - **Atenção (`egress`-only):** `tc qdisc ... netem` atua **exclusivamente na fila de saída (`egress`)** da interface onde é aplicado. Aplicar `tc netem` diretamente na NIC do receptor Linux afeta apenas o tráfego de retorno (`Linux → Windows`, feedback/ACKs) e **não** simula perda/atraso no fluxo de vídeo `Windows → Linux`.
   - Para simular perda/jitter reais no fluxo `Windows → Linux` sem alterar o host Windows, interponha uma ponte/roteador L3 em namespace Linux (`ip netns` + par `veth` com roteamento dedicado) aplicando `tc netem` no `egress` da interface `veth` voltada ao receptor (ou utilize um shaper L3 equivalente no lado Windows):
   ```bash
   # Exemplo no roteador/namespace L3 intermediário (interface egress voltada ao receptor):
   sudo ip netns exec lb-router tc qdisc replace dev veth-to-rx root netem delay 6ms 3ms loss 2%
   # Transmitir fluxo Windows -> Linux por >= 60 s e coletar rx-telemetry-netem.json
   sudo ip netns exec lb-router tc qdisc del dev veth-to-rx root
   ```
   Verifique contagem não nula de `idr_requests`, controle de `dropped_frames`, recuperação limpa de GOP sem artefatos persistentes e isolamento da fila de controle.
9. **Verificação visual e de telemetria de `ProtectedBlank`:** acione `ProtectedBlank` durante sessão ativa e confirme tela limpa (`ProtectedBlank` visível sem quadro residual), incremento de `protected_blanks` em `rx-telemetry.json` e ausência de P-frames órfãos após o blank.
10. **Desconexão limpa e abrupta:** valide encerramento gracioso (`Esc` ou `Ctrl+Shift+Q` no receptor / interrupção normal no host) e desconexão abrupta de rede (`ip link set <iface> down` temporário ou cabo desconectado por 5 s), registrando tempo de detecção de timeout/fechamento.
11. **Recuperação e auditoria de vazamentos:** reconecte a sessão após queda e, ao encerrar, verifique saída `leaked_bufs == 0`, desmontagem do monitor virtual no Windows sem handles órfãos (`nvidia-smi` / Gerenciador de Tarefas) e ausência de processos pendentes.
12. **Limpeza e *rollback*:** remova `tc qdisc` e `netns` temporários (`sudo ip netns del lb-router 2>/dev/null || true`), apague arquivos temporários de rendezvous (`shred -u ./rdv.txt` ou `Remove-Item`), desative/remova o monitor virtual de teste conforme guia `IddCx` e preserve somente os JSONs/hashes sanitizados de evidência.

### Fase C — Matriz de Aceite Final da Campanha Física (Critérios Normativos `6/6 PASS` — Concluída em `8dadfc71`)

Os 6 domínios normativos abaixo (somados às execuções baseline de Wi-Fi 6 + Wayland + Intel VA-API) formam a matriz de aceite exigida para declarar `M2_COMPLETE = True` (todos já aprovados em `5a9ffb4` / `8dadfc71`):

| # | Domínio | Procedimento / Comando | Critério Objetivo de Aceite |
|---|---|---|---|
| **1** | **Ethernet LAN** | `Invoke-M2LinuxReceiverHarness.fish` + `Invoke-M2WindowsHostHarness.ps1 -Mode Qualification -QualificationProfile 15s` e `60s` sobre cabo Ethernet dedicado | `OverallExitOk=True`, `frames_decoded >= 720` (`15s`) / `>= 2880` (`60s`), `decode_errors == 0`, `ffi_queue.events_dropped_overflow == 0` (ou recuperado via `ForceIdr`), `clock_sync_samples >= 10` |
| **2** | **Sessão `X11` Nativa** | Iniciar receptor em sessão `X11` (`DISPLAY` definido, `WAYLAND_DISPLAY` ausente), **sem `--allow-sw-fallback`**, `-Mode Qualification -QualificationProfile 60s`, alternando `F12` (`BRIDGE_TERMINAL`) | `display_backend == "x11"`, `vaapi_active == true`, `frames_presented == frames_decoded`, `decode_errors == 0`, overlay `F12` exibe `RTT_US` e `P95_US` reais (ou `N/A` se indisponível) |
| **3** | **Recuperação de Conexão** | (a) Encerramento gracioso (`Esc`/`Ctrl+Shift+Q`); (b) queda abrupta (`ip link set <iface> down` por `5 s`); (c) `tc netem delay 6ms 3ms loss 2%` em roteador/namespace L3 intermediário | Timeout detectado no prazo de heartbeat; `ForceIdr` restaura GOP sem artefatos persistentes; reconexão limpa sem processo zumbi ou porta presa |
| **4** | **Proteção de Conteúdo (`ProtectedBlank`)** | Acionar `ProtectedBlank` em sessão ativa e no encerramento; inspecionar `rx-report.json` e saída visual | `protected_blanks_rendered >= 1`, `decoder_flushes_for_protected_blank >= 1`, tela preta imediata sem quadro residual pré-blank, `protected_blank_state == "normal"` após IDR + primeira imagem recuperada (ou `blank_*` sem drenagem se encerrado antes) e zero P-frames apresentados antes da recuperação visual |
| **5** | **Utilização de Recursos** | Coletar `ResourceUsage` (`host-summary.json`: `CpuUsagePercent`, `WorkingSetBytes`, `DedicatedVramUsageBytes`, `HandleCountDelta`), `nvidia-smi` e RSS/FDs do processo `lumabridge-linux-receiver` | Sem crescimento monotônico de memória/VRAM/handles em `60 s`; `decoder_unresolved_pending_packets == 0`, `decoder_drain_failures == 0`, `frames_pending_in_ffi_at_shutdown == 0`, `leaked_bufs == 0` |
| **6** | **Rollback Administrativo** | Executar `03-Rollback-M2VirtualMonitor.ps1` (Admin) no Windows e confirmar limpeza automática de regras temporárias no `firewalld` Linux | `EnableFrameExtraction=0`, `ScreenCount=1`, snapshot inicial preservado intacto, zero regras residuais no `firewalld` (`--query-rich-rule` = `no`) e artefatos de evidência preservados |

---

## 5. Solução de Problemas Comuns

- **`VA-API hardware decode initialization failed`:** Verifique permissões em `/dev/dri/renderD128` (grupo `render`/`video`), execute `vainfo` ou especifique `--vaapi-device /dev/dri/renderD129`.
- **Firewall UDP bloqueando `QUIC`:** Confirme regras autorizadas para as portas UDP de pareamento/operação ou utilize `--lan-transport tcp-tls` / `--transport tcp-tls`.
- **Diferença de relógio entre Windows e Linux:** Os certificados autoassinados operacionais toleram até 300 s de skew inicial; diferenças maiores exigem sincronização NTP nas máquinas.
