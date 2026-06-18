# Veracode MCP Server

Servidor [MCP (Model Context Protocol)](https://modelcontextprotocol.io/) que expoe as APIs da Veracode como ferramentas para assistentes de IA como o Claude. Tambem disponibiliza uma API REST via FastAPI para integracao direta via HTTP.

## Funcionalidades

- **Autenticacao** — Validacao de credenciais com assinatura HMAC-SHA256
- **Aplicacoes** — Listar, consultar e criar perfis de aplicacao
- **Sandboxes** — Gerenciar ambientes de desenvolvimento isolados
- **Scans Estaticos (SAST)** — Upload de artefatos, prescan, scan completo e monitoramento de status
- **Scans Dinamicos (DAST)** — Listar e consultar configuracoes de analise dinamica
- **Findings** — Consultar vulnerabilidades com filtros por severidade, CWE, tipo de scan e status
- **Anotacoes** — Adicionar mitigacoes e comentarios em findings
- **Politicas** — Listar politicas de seguranca da organizacao
- **Relatorios** — Relatorio resumo e relatorio de remediacao (Markdown ou JSON) com recomendacoes de correcao por CWE

## Pre-requisitos

- Python 3.11+
- [uv](https://docs.astral.sh/uv/) (gerenciador de pacotes recomendado)
- Credenciais de API da Veracode (API ID + API Secret)

## Instalacao

```bash
# Clonar o repositorio
git clone <url-do-repositorio>
cd comunicacao_veracode

# Instalar dependencias com uv
uv sync

# Para usar tambem a API REST (FastAPI)
uv sync --extra rest
```

## Configuracao

1. Copie o arquivo de exemplo e preencha suas credenciais:

```bash
cp .env.example .env
```

2. Edite o `.env` com suas credenciais da Veracode:

```env
VERACODE_API_ID=seu_api_id
VERACODE_API_SECRET=seu_api_secret
```

> As credenciais podem ser obtidas em: **Veracode Platform > Menu do Usuario > API Credentials**

Para a regiao EU, defina tambem:
```env
VERACODE_BASE_URL=https://api.veracode.eu
```

## Uso como MCP Server (Claude)

### Claude Code / Claude Desktop

Adicione a configuracao ao seu arquivo de MCP:

```json
{
  "mcpServers": {
    "veracode": {
      "command": "uv",
      "args": ["run", "--project", "/caminho/para/comunicacao_veracode", "veracode-mcp"],
      "env": {
        "VERACODE_API_ID": "seu_api_id",
        "VERACODE_API_SECRET": "seu_api_secret"
      }
    }
  }
}
```

### Execucao direta

```bash
uv run veracode-mcp
```

## Uso como API REST

A API REST expoe os mesmos recursos via HTTP com documentacao Swagger automatica.

```bash
# Iniciar o servidor
uv run uvicorn veracode_mcp.rest_api:app --host 0.0.0.0 --port 8000
```

Acesse a documentacao interativa em `http://localhost:8000/docs`.

### Endpoints principais

| Metodo | Endpoint | Descricao |
|--------|----------|-----------|
| `GET` | `/auth/validate` | Validar credenciais |
| `GET` | `/applications` | Listar aplicacoes |
| `GET` | `/applications/{guid}` | Detalhes da aplicacao |
| `POST` | `/applications` | Criar aplicacao |
| `GET` | `/applications/{guid}/sandboxes` | Listar sandboxes |
| `GET` | `/applications/{guid}/findings` | Consultar vulnerabilidades |
| `GET` | `/applications/{guid}/summary-report` | Relatorio resumo |
| `POST` | `/applications/{guid}/remediation-report` | Relatorio de remediacao |
| `GET` | `/policies` | Listar politicas |
| `GET` | `/dynamic-analyses` | Listar analises dinamicas |
| `POST` | `/upload/applications/{id}/file` | Upload de artefato |
| `POST` | `/upload/applications/{id}/prescan` | Iniciar prescan |
| `GET` | `/upload/applications/{id}/build` | Status do build/scan |
| `POST` | `/upload/applications/{id}/scan` | Iniciar scan completo |

## Tools MCP disponiveis

| Tool | Descricao |
|------|-----------|
| `validate_credentials` | Validar credenciais da API |
| `list_applications` | Listar aplicacoes do portfolio |
| `get_application` | Detalhes de uma aplicacao por GUID |
| `create_application` | Criar perfil de aplicacao |
| `list_sandboxes` | Listar sandboxes de uma aplicacao |
| `create_sandbox` | Criar sandbox de desenvolvimento |
| `get_scan_status` | Status do ultimo scan de politica |
| `list_dynamic_analyses` | Listar configuracoes DAST |
| `get_dynamic_analysis` | Detalhes de analise dinamica |
| `get_findings` | Consultar vulnerabilidades com filtros |
| `get_finding_detail` | Detalhes completos de um finding |
| `annotate_finding` | Adicionar mitigacao ou comentario |
| `list_policies` | Listar politicas de seguranca |
| `get_summary_report` | Relatorio resumo do ultimo scan |
| `generate_remediation_report` | Relatorio de remediacao com recomendacoes |
| `upload_file` | Upload de artefato para analise estatica |
| `begin_prescan` | Iniciar fase de prescan |
| `get_build_status` | Verificar status do build/scan |
| `get_prescan_results` | Resultados do prescan (modulos detectados) |
| `begin_scan` | Iniciar scan completo manualmente |
| `get_uploaded_files` | Listar arquivos enviados |

## Arquitetura

```
src/veracode_mcp/
├── server.py          # MCP Server — registro e dispatch de tools
├── rest_api.py        # API REST (FastAPI) — endpoints HTTP equivalentes
├── client.py          # Cliente HTTP com assinatura HMAC automatica
├── upload_client.py   # Cliente para XML Upload API (upload de artefatos)
├── auth.py            # Implementacao da autenticacao HMAC-SHA256
└── reports.py         # Gerador de relatorios de remediacao (Markdown/JSON)
```

## Fluxo tipico de scan

```
1. list_applications          → Encontrar o GUID da aplicacao
2. upload_file                → Enviar artefato (JAR, WAR, ZIP, etc.)
3. begin_prescan              → Iniciar prescan (auto_scan=true para scan automatico)
4. get_build_status           → Monitorar progresso (poll a cada 2+ min)
5. get_findings               → Consultar vulnerabilidades encontradas
6. generate_remediation_report → Gerar relatorio com recomendacoes de correcao
```

## Licenca

Uso interno.
