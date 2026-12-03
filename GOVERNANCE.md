# Governança do VibeBooster

Status: proposta para aprovação do mantenedor fundador. Aplicável desde o primeiro commit; as proteções técnicas serão configuradas quando disponíveis.

## Princípios e hierarquia

1. Segurança do usuário, privacidade e integridade dos dados acima de performance.
2. Reversibilidade, mínimo privilégio e comportamento previsível acima de conveniência.
3. Simplicidade e benefício mensurável acima de quantidade de features.
4. Licença MIT, transparência de contribuições e ausência de dependência de serviço externo.

Lei e licenças aplicáveis > SECURITY/COMPLIANCE/GOVERNANCE > decisões aprovadas > PRD/ARCHITECTURE/DESIGN > issues e tarefas. Se documentos conflitarem, manter comportamento mais conservador até resolução explícita. AGENTS operacionaliza essas regras.

## Papéis

Mantenedor fundador: responsável final por escopo, permissões, licença, publicação e exceções. Maintainer: revisa e integra mudanças autorizadas. Contributor: propõe issues/PRs, não tem direito automático a merge. Agentes de IA são executores supervisionados, não autoridades; não podem conceder permissões nem aprovar seu próprio trabalho. PM prioriza, tech lead decide desenho dentro de escopo, QA valida evidências, AppSec revisa ações privilegiadas; papéis podem ser acumulados por pessoa em projeto pequeno, mas mudanças de alto risco requerem revisão independente humana ou ficam bloqueadas para release.

## Processo decisório

Issue/PR descreve problema, alternativa mais simples, riscos, critérios e evidências. Decisões duradouras (licença, arquitetura, política de segurança, dados, IPC, dependências sensíveis) em ADR curto no `docs/adr/` quando necessário. Sem comitês ou reuniões obrigatórias. Mantenedor aprova mudanças de escopo/segurança/licença. Exceções documentadas com escopo, responsável, justificativa, prazo de revisão e mitigação; nenhuma exceção permite violar direitos de terceiros ou desativar controles críticos.

## Fluxo Git

GitHub Flow; `main` estável; branch por issue, PR pequeno, sem force-push em main. Configurar ruleset/proteção de main com CI obrigatório, revisão e sem bypass ordinário quando suportado. Fase inicial de único mantenedor: revisão humana explícita e testes; ações privilegiadas não podem ir a release público sem revisão independente. Evitar exigir dois revisores para alterações triviais. Merge squash preferencial; changelog com impacto ao usuário. Não publicar secrets nem logs brutos em PRs.

## Classes de risco

| Classe | Exemplos | Gate |
|---|---|---|
| Baixa | Docs, UI estática, scanner leitura | CI + revisão normal |
| Média | Detecção de proteção, regras, métricas, IPC sem elevação | testes de regressão e revisão técnica |
| Alta | stop/start serviço, prioridade, encerramento, helper, journal, updater, assinatura | threat model, testes mock/VM, rollback/crash, revisão independente, autorização do mantenedor |
| Proibida | desligar segurança, executar script remoto arbitrário, kill indiscriminado, alterações ocultas | rejeitar |

## Releases

SemVer; tags e artefatos via CI de código revisado, hashes SHA-256, SBOM, avisos de terceiros, changelog, build reproduzível quando viável, validação de integridade. Preferir assinatura Authenticode; não alegar assinatura/reprodutibilidade se ausente. Release público com helper elevado requer análise e assinatura confiável (se indisponível, manter modo privilegiado experimental sem distribuir binário público). Nenhuma release com vulnerabilidade crítica/alta sem mitigação validada; nunca ocultar falhas. Gate de performance: publicar metodologia, limitações e consumo total. Release e publicação são decisões humanas, não ações autônomas de IA.

## Comunidade e incidentes

Discussões respeitosas, contribuições sem dados privados; aplicar CODE_OF_CONDUCT. Reporte de vulnerabilidade conforme SECURITY. Em incidente: suspender release/ação afetada, reproduzir isoladamente, corrigir, revisar, publicar comunicado sem segredos e orientar recuperação; não coletar dados sem consentimento.
