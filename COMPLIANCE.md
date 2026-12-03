# Compliance — licenças, proveniência e supply chain

## Política

O projeto adota MIT como licença proposta para seu próprio código. Isso não relicencia código de terceiros. A publicação de repositório não implica licença; sem licença clara, não reutilizar código. Não copiar de produtos proprietários, repos privados, leaks ou projetos sem autorização. Ideias podem ser referência; implementação original e documentada. Este documento é política de engenharia, não parecer jurídico.

| Categoria | Tratamento padrão |
|---|---|
| MIT, BSD-2-Clause, BSD-3-Clause, ISC, Zlib | Permissivas; revisar versão, avisos e termos específicos |
| Apache-2.0 | Aceitável mediante revisão, preservar LICENSE/NOTICE aplicável, patentes e avisos |
| Unicode-3.0, OFL-1.1, CC0-1.0, CC-BY-4.0 | Avaliar por tipo de asset, requisitos de atribuição/nome e jurisdição; não aprovação automática |
| MPL-2.0, LGPL, EPL e licenças file-level/weak copyleft | Fora do padrão; revisão jurídica/técnica e aprovação explícita antes de incorporar |
| GPL, AGPL, SSPL, BSL, Commons Clause, noncommercial, proprietary | Não incorporar ao produto por padrão; não assumir que licença pública é open source; exceção exige avaliação formal e decisão do mantenedor antes de uso, sem violar termos |
| Sem licença, desconhecida, customizada | Bloquear até esclarecimento e permissão válida |

Ferramentas de desenvolvimento não distribuídas também exigem avaliação de uso e efeitos sobre artefatos; não confundir instalação local de ferramenta com incorporação de código. Expressões SPDX `OR` permitem escolher alternativa realmente aplicável e registrar escolha; `AND` exige cumprir todas. Verificar transitivas, features, assets, build scripts, crates vendorizadas, fontes, ícones e documentação.

## Inclusão de dependência

Antes: justificar necessidade, alternativa nativa, custo em binário/memória, manutenção, origem, versão, licença e riscos. Verificar `Cargo.lock`, dependências transitivas, advisory, duplicatas; evitar git deps não fixadas e fontes não confiáveis. Depois: registrar evidência em PR e `THIRD_PARTY_NOTICES.md` quando aplicável, manter lockfile, inventário/SBOM e aviso de autoria/licença. Não adicionar componente do 21st.dev diretamente sem licença explícita; usar como inspiração e escrever implementação original. egui, windows-rs, serde e demais são candidatos, não aprovações automáticas para qualquer versão.

## CI e integridade

Configurar `cargo-deny` (licenses, advisories, sources, bans) com allowlist explícita revisada; `cargo audit` ou equivalente quando útil. Gerar SBOM SPDX ou CycloneDX para releases com ferramenta avaliada. Pin de GitHub Actions por SHA completo e revisão de permissões; evitar execução de código de PR não confiável com secrets, `pull_request_target` executando código externo, download/execute não verificado. CI com token mínimo, artefatos verificáveis, sem segredos em logs. Dependências novas passam revisão. Ferramentas e gates ainda não implementados no pacote inicial.

## IA e proveniência

Agentes não são fontes de autorização. Revisor humano deve verificar origem, licença, qualidade, segredos, cópia indevida e dependências. Registrar referência de trechos derivados, autoria/licença e alterações quando necessário. Se não souber a origem de um trecho suspeito, substituir por implementação original ou remover. Não publicar código ou dados privados trazidos por agentes.

## Dados e privacidade

Sem conta, telemetria, upload automático ou serviço externo. Coletar somente métricas necessárias; paths, command lines e usuário podem conter dados pessoais e segredos; não persistir argumentos brutos, tokens, env vars, conteúdo de arquivos ou histórico de terminal. Logs locais limitados e sanitizados; exportação voluntária com prévia, opção de apagar logs sem apagar journal de recuperação ativo. Não afirmar que zero coleta elimina todas obrigações legais. Se futuramente houver coleta, revisar LGPD e demais requisitos antes de habilitar; consentimento específico, transparência, minimização, retenção e exclusão.

## Release checklist

Licenças verificadas e avisos completos; SBOM; advisories tratados; secrets scan; checksums; revisão dos artefatos; assinatura/estado de assinatura transparente; logs sem dados sensíveis; nenhum componente não autorizado; documentação de riscos e rollback. Se falhar, bloquear publicação e registrar issue.
