# Linear — proposta de configuração

Workspace: principal (mesmo de Forja). Team independente: **VibeBooster**, chave sugerida `VIB`, sem herdar GroupIA/Forja. Projeto: **VibeBooster — v0.1 MVP**, status Planned/Backlog conforme workflow existente, sem prazo ou responsáveis inventados. Repositório pretendido: `AndersonAdelino/vibebooster` (público). Confirmar disponibilidade de nome, chave e URL ao criar. Fonte de verdade técnica é o Git; Linear acompanha execução e decisões com links a PRs/ADRs.

| Ref local (não é ID Linear) | Issue | Prioridade | Dependência | Critérios de aceite |
|---|---|---|---|---|
| B01 | Bootstrap Rust + CI Windows | Alta | — | workspace mínimo, fmt/clippy/test/build, lockfile e docs; sem ações administrativas |
| B02 | Licenças e supply chain | Alta | B01 | cargo-deny, regras aprovadas, notices, secrets scan, template de PR |
| B03 | Scanner somente leitura | Alta | B01 | CPU/RAM/commit/identidade/serviços; acesso negado explícito; benchmark inicial |
| B04 | CLI scan e status | Alta | B03 | saída humana/JSON, códigos de saída, sem alterações Windows |
| B05 | Protection Engine | Alta | B03 | raízes e dependências; PID reuse; desconhecidos protegidos; fixtures de agentes |
| B06 | Planejador TOML e dry-run | Alta | B05 | schema estrito, ações tipadas, consentimento, revalidação, plano legível |
| B07 | Journal e rollback | Alta | B06 | intenção durável, idempotência, recuperação, conflitos e testes de crash |
| B08 | Ações reversíveis + elevação mínima | Alta | B07 | mock/VM, revisão AppSec, nenhum serviço essencial, restauração exata onde possível |
| B09 | GUI egui sob demanda | Média | B04, B06 | overview, plano, estados, navegação, acessibilidade e consumo |
| B10 | Sessão ativa, IPC e tray | Média | B07, B09 | IPC restrito se necessário, GUI encerra, recuperação, no busy loop |
| B11 | Watchdog de memória | Média | B05, B10 | alertas de pressão e candidatos órfãos, sem encerramento automático |
| B12 | Benchmark e release experimental | Alta | B02–B11 | baseline/ativo/restaurado, QA Windows, gate de release e evidências públicas |

Labels opcionais: `core`, `ui`, `security`, `performance`, `compliance`, `docs`. Não criar workflow customizado complexo. Use Backlog → Todo → In Progress → Review → Done se já disponível. Não marcar issue Done sem aceite e evidência.
