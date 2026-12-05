# Roadmap — do scanner ao booster

Sem datas inventadas. Avançar por gates, não por quantidade de features.

| Gate | Entrega | Evidência necessária |
|---|---|---|
| G0 | Repo, Linear, Rust workspace mínimo, CI Windows, política de licença | Build/test e auditoria de dependências inicial; docs versionados |
| G1 | Scanner somente leitura + CLI | Snapshot, acesso negado, métricas documentadas e benchmark do scanner |
| G2 | Protection Engine + planejador dry-run | Fixtures, PID reuse, árvores, unknown default protected, plano revisável |
| G3 | Journal/rollback + mocks | Idempotência, crash em cada transição, concorrência, conflitos, recuperação |
| G4 | Ações reversíveis limitadas e helper se necessário | Prioridade/EcoQoS opt-in, testes em VM, revisão AppSec; serviços só após checar dependências |
| G5 | UI egui sob demanda + tray | UX, IPC seguro se necessário, teclado/DPI, consumo aberto/fechado |
| G6 | Memory Watchdog e benchmark | Alertas de órfãos, pressão real, cinco repetições por cenário e publicação dos resultados |
| G7 | v0.1 experimental pública | CI, licença/SBOM, segurança, rollback, checksums; assinatura para distribuição privilegiada |

## Escopo da v0.1 (decisão do mantenedor, 2026-12-03)

- **Entra:** scanner, proteção, dry-run, status, `diagnose`, GUI egui + tray, benchmark, pacote de release (SBOM, SHA-256, changelog).
- **Pré-release sem ação:** `boost --experimental`/`restore` só em build de desenvolvedor (feature `experimental-actions`) até existir revisor independente (D4/D7 no threat model VIB-8).
- **v0.2.0-alpha.1 (2026-12-05):** Memory Watchdog (somente leitura). EcoQoS (VIB-8c) e parada de serviços (VIB-8b) implementados e testados, mas só em build de desenvolvedor: os benchmarks não mostraram ganho mensurável no notebook de referência. O `restore` das releases desfaz ambos.
- **v0.1.0-alpha.2 (2026-12-03):** revisão independente aprovada (D4) e benchmark feito (docs/BENCHMARK.md); a CLI passa a incluir a ação (D8). A GUI continua somente leitura.
- **Fica para depois:** serviços + helper elevado (VIB-14), Memory Watchdog (VIB-11), EcoQoS, encerramento gracioso, perfis.
- Benchmark de ganho (PRD F12) não se aplica a esta pré-release: ela não tem ação. Obrigatório antes de uma release com ação.
- Testes de crash: runner Windows do GitHub como VM descartável (D6).
- GUI: egui + glow mantido pelo mantenedor mesmo acima do orçamento de memória do PRD no notebook de referência (~105 MiB de working set privado; ver docs/GUI.md).

Backlog futuro: perfis especializados, ETW se necessário, integração CLI com Orca/Forja, suporte WSL/Docker mediante detecção confiável (não parar ambientes ativos), migração Direct2D apenas se benchmark justificar. Não criar plugin system, cloud ou IA.
