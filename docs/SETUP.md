# Publicação inicial — GitHub e Linear

Este pacote contém documentação, não código executável. Não há repositório remoto ou time provisionado neste momento.

## GitHub

Extraia o ZIP em uma pasta nova e vazia chamada `vibebooster`. Abra o terminal PowerShell nessa pasta. Confira se `gh auth status` está autenticado na conta correta e se `git status` não aponta para outro repositório. Execute cada comando separadamente e pare em caso de erro.

```powershell
gh auth status
git init -b main
git add .
git diff --cached --stat
git diff --cached
git commit -m "docs: bootstrap VibeBooster project"
gh repo create AndersonAdelino/vibebooster --public --source=. --remote=origin --push --description "Lightweight open-source Windows performance booster for AI-powered developers."
```

Antes de publicar, revise a licença, identidade do Git, o diff e certifique-se de que a pasta só contém arquivos deste pacote, sem dados privados. Se o repositório já existir, não executar `gh repo create` novamente; confira o remoto e reconcilie o histórico sem force-push. Configure GitHub rulesets, reporting privado de vulnerabilidades e permissões mínimas assim que disponíveis. CI e checks obrigatórios devem ser implementados antes de releases.

## Linear

No workspace principal, acesse Settings → Teams → New team (o nome exato da opção pode variar). Crie **VibeBooster**, identificador sugerido **VIB**, independente dos outros times. No novo time, crie **VibeBooster — v0.1 MVP** e use o backlog em [LINEAR.md](LINEAR.md). Vincule o repositório publicado. Não utilize um time existente para contornar a ausência de permissões de criação. Configure status padrão e deixe prazo/assignee em aberto até o mantenedor decidir.

## Kickoff

Clone/abra o repositório no Orca. Envie o conteúdo integral de [../PROMPT-INICIAL.md](../PROMPT-INICIAL.md) ao agente de implementação. Primeiro PR: workspace e scanner somente leitura. Não execute ações de otimização reais.
