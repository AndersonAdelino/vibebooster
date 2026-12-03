# DESIGN — Performance Console

## 1. Direção

Ferramenta profissional, industrial minimalista, silenciosa. Referências visuais: Linear, Raycast e painéis de recursos. 21st.dev serve como inspiração, não runtime, biblioteca ou autorização para copiar código: [System Monitor](https://21st.dev/@isaiahbjork/components/system-monitor), [Card Dashboard Analytic](https://21st.dev/@admin-pstzxid/components/card-dashboard-analytic), [Usage Dashboard](https://21st.dev/@mohammadshehadeh/components/usage-dashboard). Reimplementar de forma original e respeitar licenças.

Stack proposta: Rust + egui customizado em executável GUI opcional. Não usar WebView/Electron. Core independente; considerar Direct2D/DirectWrite somente se medições justificarem. Nenhuma dependência visual será incorporada antes de revisão de licença e benchmark.

## 2. Tokens iniciais

| Token | Dark | Light |
|---|---|---|
| background | #101010 | #F7F8F6 |
| surface | #1A1A1A | #FFFFFF |
| elevated | #232323 | #F0F1EE |
| border | #303030 | #D8DCD6 |
| text | #EDEDED | #202420 |
| muted | #A3A3A3 | #525A52 |
| accent | #B9F56C | #376400 |
| warning | #FBBF24 | #855600 |
| error | #F87171 | #A62A2A |

Grid 8 px (4 para detalhes), padding 16/24, radius 8–12, borda fina, fonte do sistema Segoe UI quando viável (egui pode exigir carregamento explícito; usar fallback licenciado). Números tabulares; ícones vetoriais simples e originais ou Lucide com avisos de licença. Contraste WCAG 2.2 AA como referência (não alegar certificação), estados além de cor, foco visível, navegação por teclado, escala 100–200%, respeitar tema e reduzir movimento. Verificar suporte real de acessibilidade do egui; não prometer integração com leitor de tela sem teste.

## 3. Layout e navegação

Janela inicial aproximada 760 × 580 DIP, redimensionável. Cabeçalho compacto com marca e status. Navegação: Overview | Processes | History | Settings. Serviços aparecem como categoria na lista de ações, não como dashboard duplicado.

```
┌───────────────────────────────────────────────────────────┐
│ VibeBooster        Overview  Processes  History   Settings │
├───────────────────────────────────────────────────────────┤
│ DEVELOPMENT SESSION                          [Boost: OFF] │
│ Your workspace, uninterrupted.                             │
│ [Scan]     [Review boost plan]                             │
│ ┌─────────────────────┐ ┌───────────────────────────────┐ │
│ │ RAM available       │ │ CPU load                       │ │
│ │  -- GB              │ │ -- %       sparkline           │ │
│ │ commit -- / --      │ │ sampled at --                  │ │
│ └─────────────────────┘ └───────────────────────────────┘ │
│ PROTECTED WORKSPACE                                       │
│ Orca IDE          protected / detected / unknown          │
│ Claude Code       protected                               │
│ Codex / OpenCode  protected                               │
│ Proposed actions       --      [Review details]           │
├───────────────────────────────────────────────────────────┤
│ Local only • session status • core health                  │
└───────────────────────────────────────────────────────────┘
```

Overview: status, RAM disponível, commit, CPU, baseline, mudanças aplicadas, zona protegida. Nunca rotular RAM usada como pressão de memória. Mostrar diferença medida, período e possíveis fatores externos; não somar working sets compartilhados como ganho real.

Processes: pesquisa, filtros (protected, candidate, unknown), nome/caminho quando permitido, memória privada, idade, motivo, ação disponível. Nenhuma exclusão automática ao selecionar.

Review plan: cada regra, alvo, razão, risco, efeitos previstos, requisitos, reversão, aprovação individual. Botão Apply apenas para plano válido; mudanças de identidade ou estado invalidam a ação.

History: resumo de sessões, ações, falhas, conflitos, restauração parcial, exportação sanitizada explícita. Settings: perfis, proteção manual, acessibilidade, frequência adaptativa; sem login.

## 4. Estados

Inactive / Scanning / Review required / Applying / Active / Restoring / Recovery required / Degraded. Sem status verde quando houve falha. Distinguir protegido, desconhecido, autorizado e executado. Mensagem útil quando não há candidatos ou permissões. A GUI não executa comandos arbitrários; somente operações tipadas do core.

## 5. Motion design

Transições opcionais de 100–150 ms apenas por interação; barras interpoladas durante mudança real; nenhum loop de decoração, blur ou partícula. Respeitar reduced motion. Redesenhar somente por evento ou atualização de métricas visíveis. Encerrar GUI e liberar recursos quando usuário fecha janela; tray/core permanece somente se necessário.

## 6. Aceite

Sem dados fictícios na UI de produção; mocks identificados em desenvolvimento. Testar DPI, contraste, teclado, legibilidade, textos longos, ausência de dados, sessão ativa, rollback parcial, IPC indisponível, UAC cancelado. Medir RAM/CPU de GUI aberta e fechada e comparar com alternativa nativa antes de migrar.
