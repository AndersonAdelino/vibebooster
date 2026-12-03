# Arquitetura — mínima, nativa e segura

## Decisões iniciais

Rust stable, target x86_64-pc-windows-msvc. Um workspace pequeno, core e CLI inicialmente; GUI egui sob demanda, adicionada após baseline e segurança. Preferir `windows` ou `windows-sys` com features mínimas, medir; evitar runtime async pesado, WebView, banco, driver e servidor HTTP. JSON para journal/estado, TOML para regras declarativas. Serde quando justificável. Não transformar cada módulo em serviço ou crate.

Estrutura proposta (a implementar):

```
Cargo.toml
crates/core/src/{lib,scanner,identity,protection,planner,actions,journal,session,platform}.rs
crates/cli/src/main.rs
crates/ui/src/{main,theme,overview,processes,history}.rs
rules/*.toml
tests/fixtures/
docs/
```

O processo de CLI pode hospedar o core de sessão com tray apenas quando ativo; GUI opcional fala com core. Helper elevado temporário pode ser modo do binário ou executável separado, após threat model; nenhuma elevação permanente. Começar sem IPC até haver necessidade de sessão/GUI. Não instalar serviço ou tarefa agendada residente por padrão. Recuperação de journal na próxima abertura; não prometer recuperação automática após reboot se nenhum processo iniciar.

## Interfaces e fluxo

`scan() -> Snapshot`, `protect(snapshot, policy) -> ProtectionSet`, `plan(snapshot, rules, consent) -> Plan`, `apply(plan_id) -> SessionReport`, `restore(session_id) -> RestoreReport`. Separar leitura de escrita. Modelo de estados: idle → scan → plan → apply → active → restore → idle; falha → recovery-required. Operações serializadas e lock de sessão. Plano tem versão, hash e validade; validar identidade/condições novamente antes de cada ação. Não confiar no plano enviado pelo cliente.

CLI: `scan`, `status`, `boost --dry-run`, `boost`, `restore`, `diagnose`; `--json` quando aplicável. Sem opção de ignorar proteção crítica. Erros claros, exit codes documentados. Primeiro PR implementa só `scan` e `status` se útil.

## APIs candidatas e custo

| Necessidade | API / estratégia |
|---|---|
| Inventário | Tool Help snapshot, QueryFullProcessImageNameW, GetProcessTimes, OpenProcess com direitos mínimos |
| Memória | GetPerformanceInfo, GlobalMemoryStatusEx, GetProcessMemoryInfo (campos suportados); distinguir commit e private bytes |
| CPU | GetSystemTimes, GetProcessTimes, deltas; monotonic clock |
| Identidade | PID + creation time, caminho, sessão, publisher quando necessário, assinatura; PID reuse e parent exit tratados |
| Pressão | CreateMemoryResourceNotification / QueryMemoryResourceNotification onde adequado, amostragem adaptativa |
| Prioridades | Get/SetPriorityClass; Get/SetProcessInformation para EcoQoS quando suportado; guardar valores anteriores |
| Serviços | SCM (EnumServicesStatusEx, QueryServiceConfig, QueryServiceStatusEx, EnumDependentServices, ControlService, StartService) |
| Processos/eventos | snapshots adaptativos inicialmente; ETW somente se benefício comprovado; sem WMI polling pesado |
| UI / tray | egui reativo; Shell_NotifyIcon quando necessário; sem renderização oculta |

Validar assinaturas, suporte por build, requisitos de privilégio e semântica no código e docs oficiais antes de uso. As APIs são candidatas, não evidência de implementação. Evitar assumir capacidade de inspecionar todos os processos; acesso negado = desconhecido/protegido.

## Proteção

Denylist de segurança tem precedência sobre toda regra. Proteção dinâmica por roots de IDE/CLI reconhecidas e autorizadas, descendentes, ancestrais/terminais necessários, processos associados por identidade e contexto verificável. PID isolado, nome isolado ou inatividade não provam abandono. Proteger WSL/Docker, browser de preview, git, ssh, credenciais, Node/Python/rustc e servidores ativos por padrão. Não inferir que todo Chromium pertence a uma IDE nem que todo Node ocioso é órfão. Desconhecidos não sofrem ações. Nunca tocar componentes essenciais; consultar dependências/serviços compartilhados, inclusive svchost. Não matar svchost.

## Regras

TOML schema versionado, somente tipos de ação enumerados, parâmetros limitados e validados, sem shell, URL ou comandos arbitrários. Identidade, publisher/path e condições explícitos. Catálogo padrão conservador; regras novas desabilitadas até revisão. Nomes exemplificativos em `rules/README.md`; nenhum perfil ativo neste pacote. Exemplo de ação inicial: reduzir prioridade de processo opcional de terceiro previamente autorizado e identificado. Não aumentar acima do normal por padrão. EcoQoS como opção medida. Serviços: stop temporário apenas após revisão/consentimento, checagem de dependências, não mexer no tipo de inicialização e não parar se já estava parado.

## Journal e rollback

Por usuário em LocalAppData; ações de máquina em local com ACL apropriada e acesso mínimo. O helper não confia em arquivo de usuário como autorização. Versão, session UUID, regra/hash, alvo e identidade, estado anterior, estado esperado, estado `pending/applied/restored/conflict/failed`, timestamps, erro sanitizado. Persistir e sincronizar registro de intenção antes da operação; gravar resultado; usar substituição atômica e recuperação de escrita interrompida. Recuperar `pending` inspecionando estado efetivo, não presumir sucesso. Inversões em ordem reversa. Comparar identidade e estado atual; não sobrescrever alterações externas. Restore idempotente, resultado parcial explícito; apps reabertos não recuperam necessariamente dados. Nunca encerrar automaticamente por suspeita de orphan ou vazamento.

## IPC e elevação (antes de F05)

Named pipe local com ACL, identidade de cliente/servidor verificável, rejeitar clientes remotos e sessão/SID inesperados, protocolo versionado, tamanho limitado, timeouts, replay/concorrência tratados, permissões tipadas. Sem execução arbitrária, sem confiar em PID/paths/consentimento vindos do cliente. Helper com UAC quando necessário, verifica política/identidade/estado e encerra após ação. Sem tokens em logs. Revisão de segurança antes de uso real; testar cancelamento e troca de processo.

## Performance

Core idle: aguardar eventos/timers, não busy loop. Amostrar lentamente quando estável (ponto de partida 5–15 s), mais rápido só com UI visível ou pressão (1–2 s), recuar com histerese. Não revalidar assinatura e inventário completo a cada tick; cache limitado por identidade e expiração. Métricas em ring buffer fixo, logs limitados, sem alocações massivas nem subprocessos a cada amostra. Cargo release: comparar opt-level z, 2 e 3, LTO e strip; não usar `panic=abort` sem avaliar recuperação. GUI fechada deve liberar processo e memória. Medir em hardware real, não só VM.

## Referências primárias para validação

- Windows API: https://learn.microsoft.com/windows/win32/api/
- Rust Windows bindings: https://github.com/microsoft/windows-rs
- Sysinternals RAMMap: https://learn.microsoft.com/sysinternals/downloads/rammap
- Windows Performance Toolkit: https://learn.microsoft.com/windows-hardware/test/wpt/
- egui: https://github.com/emilk/egui
- Orca: https://github.com/stablyai/orca
- cargo-deny: https://github.com/EmbarkStudios/cargo-deny

Links são pontos de partida; registrar documentação, versão e evidência consultadas em cada implementação.
