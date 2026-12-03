# PRD — VibeBooster

Status: proposta inicial • versão 0.1 • 2026-12-02

## 1. Problema e público

Desenvolvedores com máquinas de recursos limitados, especialmente os que executam múltiplos agentes CLI, IDEs, worktrees e previews, enfrentam competição de processos opcionais e acúmulo de processos ao longo do dia. Percentual de RAM em uso sozinho não é evidência de pressão. O produto deve melhorar o trabalho real, não apenas o número do Gerenciador de Tarefas.

Primeiro cenário: Windows, Orca IDE, Claude Code, Codex e OpenCode, múltiplos servidores locais e navegadores. Produto independente, comunidade open source, sem infraestrutura externa.

## 2. Promessa

Um clique para iniciar uma sessão de desenvolvimento com menos interferência de fundo; outro clique para restaurar o que foi alterado. A primeira ativação exige revisão do plano e consentimento granular. Ativações seguintes só repetem ações aprovadas cujas condições ainda sejam válidas. Nenhuma otimização é melhor que uma otimização insegura.

## 3. Jornada

1. Abrir → coletar baseline de recursos → detectar ambiente de desenvolvimento.
2. Mostrar ações propostas, motivo, riscos, reversibilidade e candidatos protegidos.
3. Aprovar individualmente ou usar perfil já aprovado; executar plano validado.
4. Sessão ativa: monitoramento adaptativo, alertas e métricas comparáveis.
5. Desativar: restaurar alterações de configuração; apresentar conflitos, falhas e apps que não podem recuperar estado interno.
6. Se houver crash/reboot, detectar journal incompleto antes de nova sessão e oferecer recuperação segura.

## 4. Requisitos funcionais

| ID | Requisito | Prioridade / aceite |
|---|---|---|
| F01 | Scanner CPU/RAM/commit/processos/serviços | P0; leitura sem admin quando possível; lacunas explícitas; sem alterar o SO |
| F02 | Identidade e proteção | P0; PID + criação, caminho, assinatura quando disponível, árvore, sessão e relações; desconhecido preservado |
| F03 | Planejador de regras | P0; dry-run determinístico; plano de ações, condições, consentimento e impacto |
| F04 | Journal e recuperação | P0; snapshot antes de qualquer alteração; gravação durável; rollback idempotente e detecção de conflitos |
| F05 | Ações reversíveis | P0; prioridades abaixo do normal/eco para alvos autorizados; serviço opcional com dependências verificadas; sem mudar startup type padrão |
| F06 | Encerramento gracioso | P1; somente app autorizado, checar atividade/dados não salvos quando possível; avisar que relançar não restaura sessão; sem kill automático |
| F07 | Watchdog | P1; detectar pressão e possíveis órfãos; recomendar antes de agir; sem despejar cache |
| F08 | CLI | P0; scan, status, boost --dry-run, boost, restore, diagnose; saída estruturada --json quando útil |
| F09 | GUI e tray | P1; overview, processos, plano, histórico e configurações; GUI pode fechar sem perder sessão; tray opcional |
| F10 | Perfil protegido | P0; Orca/CLIs/terminal/runtimes/Git/preview e dependências; WSL/Docker preservados por padrão |
| F11 | Perfis | P1; Eco e VibeCoder; avançado somente após evidência e consentimento; sem ações críticas mesmo no avançado |
| F12 | Benchmark | P0 antes de release ativo; baseline, ativo, restaurado; métricas reais; ambiente e metodologia publicados |

## 5. Requisitos não funcionais

- Core sem GUI: meta experimental de 5 MB de private working set em repouso e CPU média abaixo de 0,5%; também medir private bytes e memória total de todos os componentes.
- Binário core: meta de 5 MB; GUI: orçamento inicial de 50 MB de private working set quando aberta, validar custo real de renderização; não contar cache compartilhado como RAM privada.
- Sem promessa de tempo/ganho; ativação com operações demoradas deve mostrar progresso e permitir cancelar com recuperação.
- Uma única sessão ativa por usuário/máquina conforme escopo da ação, mutex/lock, journal versionado, falha fechada.
- UI sem elevação permanente; operações privilegiadas apenas via helper restrito e consentimento UAC.
- Sem coleta de tokens, variáveis de ambiente secretas, conteúdo de projetos ou envio de diagnóstico por padrão.
- Windows 11 x64 prioritário; testar edições Home/Pro, DPI e builds suportadas. Compatibilidade adicional somente com testes.

## 6. Fora do escopo

Limpeza de standby/working set como otimização recorrente; pagefile tweaks; debloat permanente; desinstalação; desativar Defender, firewall, UAC, Windows Update, drivers e serviços críticos; suspender processos indiscriminadamente; prioridade realtime; scripts arbitrários; driver kernel; cloud; IA; rastreamento; gerenciamento de worktrees; integração profunda com IDE.

## 7. Métricas de sucesso e release gate

Comparar mediana e dispersão (mínimo 5 repetições como ponto inicial) de RAM disponível, commit/limite, private bytes, faults relevantes, CPU idle, I/O, build/test/preview, latência e consumo do próprio utilitário. Testar warm cache e cold start controlado. Sucesso: nenhuma perda de estado de ambiente protegido, recuperação demonstrada, nenhuma regressão relevante não explicada, benefício real em pelo menos um cenário representativo e zero vulnerabilidades críticas/altas não tratadas para release público. Metas são hipóteses, não marketing.
