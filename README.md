# mcp-audit

Inventário e auditoria **local** dos servidores MCP instalados nos harnesses de
uma máquina, com tela no terminal. Read-only, sem daemon, sem snapshot e sem
imprimir valor de segredo — só o nome da chave e um HMAC efêmero para detectar
credencial compartilhada.

Os exemplos são sanitizados: a política real de uma frota (hosts, runbooks e
credenciais) deve ficar no seu próprio repositório/config privado.

Stack: Node LTS (via `mise`), TypeScript executado nativamente, TUI na
biblioteca `tui` e binário nativo pelo `scriptc`.

```
$ mcp-audit
mcp-audit · linux-box · linux                    6 harnesses · 42 servers · 2 high
  sev  código         harness   servidor             detalhe
  !!   risky-combo    opencode  firefox-devtools,pla browser junto de credencial privilegiada (jira, notion, railway, sql-mcp-gateway)
  !!   literal-secret codex     memory-service       header Authorization em texto puro
  ·    http-remote    codex     memory-service       100.64.0.10 em tailnet sem TLS (WireGuard cifra; falta auth/ACL)
```

Lê opencode, Claude Code (CLI e desktop), Codex, Gemini CLI, Cursor, VS Code e
Continue, tanto no escopo global quanto nos `opencode.json` / `.mcp.json` /
`.vscode/mcp.json` / `.cursor/mcp.json` de projeto.

## Regras

| código | severidade | o que pega |
|---|---|---|
| `unpinned` | high | `@latest`, `npx -y pkg` sem versão, `uvx pkg` sem `==`, imagem Docker sem tag fixa, range (`^1.2`) |
| `literal-secret` | high | token/API key em `env`/`header` em texto puro (aceita `{env:}` / `{file:}` / `${VAR}`) |
| `risky-combo` | high | servidor de browser e credencial privilegiada (cloud, DB, Jira, deploy) no mesmo harness |
| `http-remote` | high/medium/low | endpoint `http://` fora de loopback; tailnet = low (WireGuard cifra, mas não autentica) |
| `shared-secret` | medium | a mesma credencial usada por mais de um servidor |
| `drift` | info | servidor global presente só em parte dos harnesses |
| `source-error` | low | config ilegível ou inválido |

## Uso

```sh
mise install        # Node LTS 26.14.0 (npm vem junto)
npm install
npm run dev            # abre a tela (TUI)
./bin/mcp-audit scan   # texto
./bin/mcp-audit scan --json > baseline.json
./bin/mcp-audit scan --fail-on medium   # exit 1 se houver >= medium
./bin/mcp-audit diff baseline.json      # exit 3 se apareceu servidor/achado
npm run build          # scriptc -> mcp-audit-bin (bin prefere o nativo)
```

Na TUI: `↑↓` navega, `enter` abre o detalhe da regra, `r` recalcula, `q` sai.
`--json` e qualquer saída não-TTY caem no modo texto, então serve em script.

## Política e geração (`check` / `render`)

O scan acha; a política decide. `examples/policy.toml` define perfis
(`dev` = browser sem credencial, `ops` = credencial sem browser), pins e um
catálogo canônico de servers. A partir dele:

```sh
mcp-audit check  --policy examples/policy.toml --profile dev
mcp-audit render --policy examples/policy.toml --profile dev \
  --harness opencode --out ~/mcp/dev
mcp-audit apply  --policy examples/policy.toml --profile dev \
  --harness opencode --dry-run
```

`check` sem `--profile` avalia todos os perfis (cada um só olha os harnesses
que declara); `--harness` **sobrescreve** o conjunto do perfil, para auditar uma
sessão `ops` rodando em outro harness. Falha em high (forbidden, unexpected, unpinned, literal-secret,
risky-combo) e serve de pre-commit: veja `examples/hooks/pre-commit`.
`render` gera config **nativa** de opencode, Claude (`.mcp.json`), Codex
(`config.toml`) ou VS Code, com pinos aplicados e sem os servers proibidos —
enforcement por construção, sem runtime novo. Para uma máquina que já tem
config, `apply` filtra e pina **no lugar** (não inventa server), com `--dry-run`
e backup automático em `~/.local/state/mcp-audit/backups/`.

O agente também precisa **saber** que os perfis existem. `mcp-audit profiles`
lista o que cada perfil tem e o que está carregado; `mcp-audit instructions
--install` grava um bloco gerenciado em `~/.config/opencode/AGENTS.md` e
`~/.claude/CLAUDE.md` com a regra: pedir ao usuário, nunca habilitar credencial
por conta própria. A troca de perfil é explícita (`profile use`).

> OpenCode V2 usa `disabled: true`; `enabled: false` é ignorado. O audit
> respeita essa diferença — foi assim que um falso "conforme" no Mac apareceu.

O `panel` aceita `--policy` e acrescenta a coluna `pol` por host. A política é
avaliada **localmente** sobre o relatório que veio por SSH — ela nunca é enviada
para as máquinas. Um dashboard pode usar isso na coluna de conformidade.

O cenário completo (três máquinas, onboarding, plantão, exceção com rollback)
está em [`docs/cenario.md`](docs/cenario.md), e a decisão de não construir um
gateway está no [ADR 0001](docs/adr/0001-control-plane-nao-gateway.md).

## Troca de perfil por comando

`profile` salva/restaura a seção MCP de um harness no estado local:

```sh
mcp-audit profile save dev --harness opencode
mcp-audit profile use ops --harness opencode --dry-run
mcp-audit profile use ops --harness opencode --ttl 30m
# depois: `opencode reload` ou nova sessão no app
mcp-audit profile revert --harness opencode   # ou use dev
```

`use` atualiza o perfil ativo antes de trocar (lossless), faz backup do estado
anterior e escreve só a seção MCP. O `check` sem `--profile` segue o perfil
ativo por harness — trocar para ops não vira "forbidden" falso.

## Painel de várias máquinas

**Sem daemon e sem snapshot**: o `panel` conecta por
SSH na hora, manda o `core.ts` (sem dependências) por stdin, roda com o runner
do host e agrega o JSON. Nada é instalado e o `/tmp` remoto é apagado no fim.

```sh
cp hosts.example.toml ~/.config/mcp-audit/hosts.toml
./bin/mcp-audit panel
./bin/mcp-audit panel --include-company
./bin/mcp-audit panel --json     # contrato para um dashboard renderizar
```

Host com tag `company` é ignorado por padrão. Cada host pode declarar `runner`:

```toml
runner = "$HOME/.local/bin/mise exec -- node"   # Node LTS do mise, sem depender do PATH do SSH
```

## Por que não é um daemon

- config de MCP muda a toda hora; snapshot envelhece e mente;
- um coletor rodando como serviço é mais superfície de ataque do que o problema
  que ele audita;
- consulta ao vivo deixa claro de quem é o custo (o SSH) e quando aconteceu.

## Estrutura

| arquivo | papel |
|---|---|
| `src/core.ts` | descoberta, regras, relatório e CLI. **Zero dependências**: é o que viaja no SSH |
| `src/policy.ts` | política TOML, `check` e `render` por harness |
| `src/app.ts` | tela (`tui`): achados, detalhe da regra, refresh |
| `src/main.ts` | escolhe TUI (TTY, sem args) ou CLI |
| `bin/mcp-audit` | prefere `mcp-audit-bin`; senão `node src/main.ts` |
| `examples/` | `policy.toml`, hook de pre-commit |
| `docs/` | cenário de uso e ADR |
| `test/` | `node --test` (core, política e tela) |

## Limites conhecidos

- Não executa MCP server nem valida se ele responde; audita **configuração**.
- Não detecta segredo embutido em código de server local (binário/script).
- Tailnet é tratada como cifrada (WireGuard): o achado é sobre autenticação e
  ACL, não sobre cleartext na rede.
- Harness novo entra em `globalPaths()`/`harnessFor()`.
- O painel funciona a partir do checkout (manda `core.ts`); o binário nativo não
  carrega o próprio fonte.

## Testes

```sh
npm test          # 28 testes
npm run typecheck # tsc --noEmit
```
