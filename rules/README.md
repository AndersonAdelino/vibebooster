# Catálogo de regras

Formato v1 implementado (somente dry-run): ver [example.toml](example.toml) e [docs/PLANNER.md](../docs/PLANNER.md). Catálogo em TOML com schema versionado, ação tipada, condição de identidade (publisher/path), verificação de proteção, direitos mínimos, consentimento e inversão. Regra desconhecida, inválida ou não revisada é rejeitada. Nunca aceitar shell scripts/comandos arbitrários. Catálogo comunitário não pode sobrescrever denylist de segurança. Ações opcionais desabilitadas por padrão até aprovação e evidência. Ver ARCHITECTURE e COMPLIANCE.
