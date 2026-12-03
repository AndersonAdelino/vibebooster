# Segurança

## Escopo e divulgação

Ainda em pré-implementação, sem versão suportada. Ao publicar releases, manter tabela de versões suportadas. Reporte vulnerabilidades por GitHub Private Vulnerability Reporting quando habilitado. Se não estiver disponível, solicite um canal privado ao mantenedor sem expor detalhes em issue pública. Não envie tokens, dumps ou dados pessoais. Não realizar testes em máquinas de terceiros sem autorização.

## Fronteiras de confiança

UI/CLI não elevados; core; helper elevado sob demanda; regras locais tratadas como entrada não confiável; journal com ACL; Windows APIs. Threats: PID reuse, TOCTOU, falso positivo de processo órfão, corrupção de journal, abuso de IPC/UAC, troca de binário/serviço, regras maliciosas, supply chain, vazamento de argumentos, corrida entre sessões.

Controles: least privilege, identidade + creation time + handle quando possível, revalidação de dependências, proteção fail-closed, schemas tipados e limitados, helper sem shell/arbitrary exec, ACL/autenticação de IPC, validação independente no helper, journal durável anterior à ação, rollback conservador, timeout e single-session lock. Ações desconhecidas rejeitadas. Não executar regras baixadas. Logs locais sem conteúdo sensível.

## Nunca fazer

Desativar Defender/firewall/UAC/Windows Update, serviços essenciais de rede, entrada, áudio, RPC, drivers, pagefile; alterar políticas de segurança; matar processos críticos, processos protegidos ou desconhecidos; limpar RAM artificialmente; força de encerramento padrão; desinstalar componentes; usar driver próprio; ignorar consentimento. Não bloquear trabalho/serviços protegidos para ganhar benchmark.

## Testes obrigatórios antes de ações reais

PID reutilizado, processos pai mortos, acesso negado, serviço compartilhado/dependentes, UAC cancelado, app com trabalho não salvo, serviço reiniciado por outra ferramenta, crash antes/depois de aplicar, journal truncado, reboot, conflitos de estado, IPC cliente não autorizado, regra inválida, concorrência, WSL/Docker ativo, múltiplos agentes e browser preview. Mock e VM descartável primeiro. Testes em computador pessoal somente com plano explícito aprovado. Revisar COMPLIANCE e verificar dependências antes de release.
