# Cenário de uso: segunda-feira com três máquinas

Persona: você, SRE, com o parque real — `linux-box` (Linux pessoal), `work-mac`
(máquina da empresa, tailnet da empresa) e `laptop`. Quatro harnesses
(opencode, Claude, Codex, VS Code) e um monte de MCP espalhado.

## 08:50 — o retrato

O dashboard mostra a frota:

```
dashboard · terminal · mcp            3 hosts · 1 fora · 1 high · 55 servers
 host               servers  high  med  low  pol   nota
 linux-box              36       !1     —    1    !11   forbidden (railway)
 laptop              0        —     —    —    —     ssh: Connection refused
 work-mac       19       —      —    —    ok    conforme
```

Depois do ajuste no Mac, ele zera; `linux-box` continua com 1 high — o browser
dividindo contexto com credencial de produção. O painel não te diz o que fazer,
só que existe.

## Instalação (feita nas duas máquinas)

```sh
mkdir -p ~/.config/mcp-audit/hooks
cp examples/policy.toml ~/.config/mcp-audit/policy.toml
cp examples/hooks/pre-commit ~/.config/mcp-audit/hooks/pre-commit
```

- `linux-box`: política + hook nos três repos que versionam `.mcp.json`
  (`repo-a`, `repo-b`, `repo-c`).
- `work-mac`: política + fonte do `mcp-audit` em `~/projects/mcp-audit` +
  shim `~/.local/bin/mcp-audit` (Node LTS via mise, sem `node_modules`).
  O hook fica pronto em `~/.config/mcp-audit/hooks/`, mas não há repo de config
  lá para ativá-lo.

## 09:10 — o dev novo precisa de ambiente

O caminho antigo: copiar o `opencode.json` de alguém e levar `aws`, `jira` e
`railway` junto, porque "era o que estava lá".

O caminho com política:

```sh
mcp-audit check --policy ~/.config/mcp-audit/policy.toml --profile dev
```

```
mcp-audit check · policy.toml · perfil todos
4 harnesses · 36 servers · 11 high

HIGH
  forbidden      codex     railway              "railway" está na lista de proibidos do perfil dev
  forbidden      opencode  jira                 "jira" está na lista de proibidos do perfil dev
  forbidden      opencode  notion               "notion" fora do allow do perfil dev
  forbidden      opencode  railway              "railway" está na lista de proibidos do perfil dev
  forbidden      opencode  sql-mcp-gateway      "sql-mcp-gateway" fora do allow do perfil dev
  risky-combo    opencode  firefox-devtools,pla browser junto de credencial privilegiada
  unexpected     opencode  dashboard              "dashboard" fora do allow do perfil dev
```

Repare nas duas últimas linhas: uma é o problema estrutural (browser com
credencial), as outras são **drift** — `dashboard`, `fila`, `prumo`, `varre` entraram
hoje sem passar por revisão. A política não sabe se são bons; ela sabe que não
foram decididos.

Agora o ambiente limpo, gerado e não copiado:

```sh
mcp-audit render --policy ~/.config/mcp-audit/policy.toml --profile dev \
  --harness opencode --out ~/mcp/dev
```

`~/mcp/dev/opencode.json` contém 12 servers — browsers, git, memória, jogos —
com versões fixas e **sem** `jira`, `aws`, `railway`, `sql-mcp-gateway`,
`notion`. O onboarding deixa de ser "copie o meu" e passa a ser "rode o
render do perfil".

## 09:30 — o plantão precisa de Jira

A pessoa de ops abre o Claude com o perfil `ops`:

```sh
mcp-audit render --policy ~/.config/mcp-audit/policy.toml --profile ops \
  --harness claude --out ~/mcp/ops
```

`.mcp.json` com `jira`, `aws`, `github`, `railway`, `sql-mcp-gateway` — e
nenhum browser. O browser fica no opencode, para desenvolvimento; a credencial
fica no Claude, para operação. Nenhum harness carrega os dois.

## 10:00 — o guardrail

O hook de pre-commit só age quando um config de MCP mudou:

```sh
# examples/hooks/pre-commit
changed=$(git diff --cached --name-only --diff-filter=ACMR \
  | grep -E '(^|/)\.mcp\.json$|(^|/)opencode\.jsonc?$|(^|/)\.codex/config\.toml$|(^|/)mcp\.json$' || true)
[ -z "$changed" ] && exit 0
exec mcp-audit check --policy "${MCP_POLICY:-$HOME/.config/mcp-audit/policy.toml}" \
  --profile "${MCP_PROFILE:-dev}" --fail-on high
```

Se alguém colar `aws@latest` no perfil `dev`, o commit local falha — sem GitHub
Actions, sem custo de CI, alinhado ao modo low cost.

## 10:15 — exceção com prazo

Precisa de Jira no opencode durante um incidente? Liga a entrada
(`"enabled": true`) por 30 minutos. O `check` acusa, o dashboard mostra, e o
`render --profile dev` restaura o estado conforme no fim. A exceção existe, é
visível e tem rollback — em vez de virar configuração permanente que ninguém
lembra por que está ali.

## 11:00 — conformado

```sh
mcp-audit apply --profile dev --harness opencode
# removidos: jira, notion, railway, sql-mcp-gateway · backup em ~/.local/state/mcp-audit/backups/
mcp-audit apply --profile dev --harness codex
# removidos: railway

mcp-audit check --policy ~/.config/mcp-audit/policy.toml
# 4 harnesses · 31 servers · 0 high
# em conformidade.

mcp-audit panel --policy ~/.config/mcp-audit/policy.toml --include-company
#  linux-box        31  0  ok  conforme
#  laptop     19  0  ok  conforme
```

`apply` é o par do `render`: `render` gera de um catálogo (máquina nova),
`apply` filtra a config existente (máquina que já tem). Nenhum dos dois
sobrescreve o que não é MCP; ambos fazem backup e aceitam `--dry-run`.

## O que esse fluxo NÃO resolve

- **prompt injection dentro de uma tool permitida**: se o browser é permitido no
  perfil, o conteúdo que ele traz é confiável apenas por contexto. A mitigação é
  aprovação em escrita e segmentação — não a política sozinha.
- **isolamento de processo/rede**: continua sendo container + egress
  (`Toolhive`, Docker, Cloudflare Gateway).
- **custódia de credencial**: chave no keyring/`{file:}` é o mínimo; para
  multi-conta com OAuth e revogação, o runtime é Executor/Cloudflare, não esta
  ferramenta.
- **alta disponibilidade**: o `check`/`render` é CLI; se ele sumir, os configs
  gerados continuam válidos. É a vantagem de gerar config nativa.

## Números que justificam manter isso

- onboarding de um dev: de ~30 min copiando config para ~5 min rodando o render;
- credencial de produção em perfil de desenvolvimento: zero por construção;
- drift (server novo sem revisão): detectado no próximo `check`, não no próximo
  incidente;
- exceções: com dono e prazo, não herdadas.
