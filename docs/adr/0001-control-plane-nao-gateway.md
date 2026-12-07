# ADR 0001 — control plane de MCP, não gateway

**Status:** aceito · 2026-12-06
**Contexto do parque:** 3 máquinas, 4 harnesses, ~36 servers, duas trust
domains (pessoal e empresa), tailnets separadas.

## Contexto

O problema não é falta de um proxy MCP: Executor, Cloudflare Portals e
MCPJungle resolvem endpoint único, custódia de credencial e política por tool.
O que nenhum deles resolve para o nosso parque é:

1. inventário dos configs que **cada harness carrega em cada máquina**;
2. drift entre harnesses (server entrou sem revisão);
3. segmentação por propósito (browser nunca no mesmo contexto de credencial);
4. evidência de que o estado atual está conforme uma política;
5. geração de config nativa a partir de uma decisão, em vez de cópia manual.

## Decisão

**Não** construir gateway, cofre de credencial, OAuth AS, proxy ou sandbox.
**Construir** o control plane fino:

- `policy` declarativa (TOML): perfis, allow/deny, pins, catálogo canônico;
- `check`: compara o scan do parque com um perfil e falha em high;
- `render`: gera config nativa por harness a partir do perfil;
- `panel`: frota agregada (dashboard/app) para leitura;
- evidência: check em pre-commit e relatório de drift.

Runtime e custódia são **adotados** por trust domain: Executor local no pessoal,
Cloudflare Portals na empresa, keyring/`{file:}` no mínimo, container/egress
para isolamento.

## Alternativas consideradas

| alternativa | por que não |
|---|---|
| construir gateway completo (cobrir o Executor) | herda on-call de OAuth/DCR, refresh, revogação, multi-tenant, HA; bug no cofre é incidente de segurança |
| só adotar Cloudflare Portals | resolve acesso, não resolve drift de config local nem segmentação por harness no desktop |
| só processo manual (wiki + revisão) | não escala, não detecta drift, não gera config |
| só `mcp-audit scan` | acha, mas não decide nem previne; falta política e geração |

## Consequências

**Positivas:** enforcement por construção; saída fácil (configs nativas);
política plugável a qualquer runtime; custo de manutenção de uma CLI.

**Negativas:** política vira mais um artefato para manter; `check` só enxerga
configuração, não comportamento em runtime; exige disciplina para rodar o
`render` após mudanças.

## Exit plan

- política em TOML aberto, sem importar a ferramenta no runtime;
- `render` emite config nativa: parar de usar o gerador não quebra harness;
- endpoint do gateway por variável/URL: trocar Executor por Cloudflare sem
  reescrever política;
- evidência em JSON + assinatura padrão (age/gpg), exportável.

## Validação (PoC de 2 semanas)

1 squad, 5 devs, 2 perfis (`dev`/`ops`). Continua se mover: tempo de onboarding,
credenciais duplicadas removidas, drift detectado antes de incidente, combos
bloqueados. Se não mover, o problema era processo — e a ferramenta vira
relatório, não guardrail.

## Reavaliação

- se o time crescer além de ~15 devs ou precisar de HA/tenant isolation;
- se o fornecedor adotado ganhar policy-as-code e inventário multi-máquina;
- se o custo de manter a política passar de 1 pessoa/semana.
