# Guia de Análise de Vulnerabilidades com a API do Veracode

> **Para quem é este guia?**  
> Este documento é voltado para desenvolvedores iniciantes que querem usar a API do Veracode para analisar vulnerabilidades em seus projetos, sem precisar navegar manualmente pela interface gráfica da plataforma.

---

## Índice

1. [O que é o Veracode?](#1-o-que-é-o-veracode)
2. [Pré-requisitos](#2-pré-requisitos)
3. [Gerando suas Credenciais de API](#3-gerando-suas-credenciais-de-api)
4. [Como funciona a Autenticação](#4-como-funciona-a-autenticação)
5. [Estrutura das APIs](#5-estrutura-das-apis)
6. [Enviando seu Código para Análise](#6-enviando-seu-código-para-análise)
7. [Fluxo Completo de Análise](#7-fluxo-completo-de-análise)
8. [Referência dos Endpoints Principais](#8-referência-dos-endpoints-principais)
9. [Entendendo os Resultados](#9-entendendo-os-resultados)
10. [Boas Práticas](#10-boas-práticas)
11. [Dicas para Iniciantes](#11-dicas-para-iniciantes)

---

## 1. O que é o Veracode?

O Veracode é uma plataforma de segurança de aplicações que permite escanear seu código em busca de vulnerabilidades antes de colocar o software em produção. Ele oferece diferentes tipos de análise:

| Tipo | Sigla | O que faz |
|------|-------|-----------|
| Análise Estática | SAST | Analisa o código-fonte sem executá-lo, encontrando falhas como SQL Injection e XSS |
| Análise Dinâmica | DAST | Executa a aplicação e testa comportamentos em tempo real |
| Análise de Composição | SCA | Verifica vulnerabilidades em bibliotecas e dependências open source |
| Teste Manual | MPT | Pentest realizado por especialistas humanos |

> **Analogia:** Pense no Veracode como um "revisor de código de segurança" automatizado. Assim como um compilador encontra erros de sintaxe, o Veracode encontra erros de segurança.

---

## 2. Pré-requisitos

Antes de começar, você precisa ter:

- [ ] **Conta no Veracode** — fornecida pelo administrador da sua organização
- [ ] **Perfil no domínio correto** — acesse `https://analysiscenter.veracode.com` (região comercial)
- [ ] **Acesso de rede liberado** — porta 443 aberta para `api.veracode.com`
- [ ] **Papel (role) adequado** — dependendo do que quer fazer:
  - Listar aplicações: papel `Creator` ou `Security Lead`
  - **Fazer upload e iniciar scan:** papel `Creator`, `Submitter` ou `Upload and Scan API`
  - Ver vulnerabilidades: papel `Reviewer`, `Security Lead` ou `Results API`
  - Anotar/mitigar: papel `Reviewer`, `Mitigation Approver` ou `Mitigation API`

> **Dica:** Se não sabe qual papel você tem, fale com o administrador da conta Veracode da sua empresa.

---

## 3. Gerando suas Credenciais de API

As credenciais são compostas por dois valores:
- **API ID** — identificador público (como um "usuário")
- **API Secret** — chave secreta (como uma "senha", mas nunca é enviada diretamente)

### Passo a passo para gerar

1. Acesse a plataforma Veracode e faça login
2. Clique no **menu do seu usuário** (canto superior direito)
3. Selecione **"API Credentials"**
4. Clique em **"Generate API Credentials"**
5. **Copie e guarde** o API ID e o API Secret — a plataforma só exibe o Secret uma vez

> **ATENÇÃO:** Nunca salve suas credenciais diretamente no código ou em arquivos que vão para o Git. Use variáveis de ambiente ou um gerenciador de segredos.

### Configurando as variáveis de ambiente

```bash
# Linux / macOS
export VERACODE_API_ID="seu_api_id_aqui"
export VERACODE_API_SECRET="seu_api_secret_aqui"

# Windows (PowerShell)
$env:VERACODE_API_ID = "seu_api_id_aqui"
$env:VERACODE_API_SECRET = "seu_api_secret_aqui"
```

### Validade das credenciais

As credenciais HMAC expiram após **365 dias** por padrão. O Veracode envia alertas por e-mail 7 dias e 1 dia antes do vencimento. Configure lembretes no seu calendário para renová-las antes que expirem e interrompam suas integrações.

---

## 4. Como funciona a Autenticação

O Veracode usa um mecanismo chamado **HMAC-SHA256** para autenticar cada requisição. Diferente de uma senha comum, o Secret nunca é enviado pela rede — ele é usado para **assinar** a requisição matematicamente.

### Por que isso é seguro?

Imagine que você envia uma carta com um selo de cera. O receptor sabe que só você tem o carimbo original. Se alguém interceptar a carta e alterar o conteúdo, o selo ficará quebrado. O HMAC funciona da mesma forma: qualquer alteração na requisição invalida a assinatura.

### O que vai no cabeçalho de autorização

Toda requisição deve incluir o cabeçalho `Authorization` com este formato:

```
Authorization: VERACODE-HMAC-SHA-256 id={API_ID},ts={timestamp_ms},nonce={nonce},sig={assinatura}
```

| Campo | O que é |
|-------|---------|
| `id` | Seu API ID |
| `ts` | Timestamp atual em milissegundos (ex: `1718630400000`) |
| `nonce` | Valor aleatório de 32 caracteres hexadecimais, único por requisição |
| `sig` | Assinatura HMAC-SHA256 gerada a partir dos dados acima + seu Secret |

### Na prática: você não precisa fazer isso manualmente

Este projeto já inclui a implementação completa de assinatura no arquivo `src/veracode_mcp/auth.py`. Todas as requisições são assinadas automaticamente. Se você usar o servidor REST (`rest_api.py`) ou o servidor MCP (`server.py`), basta definir as variáveis de ambiente e as chamadas serão autenticadas sozinhas.

---

## 5. Estrutura das APIs

Todas as APIs REST do Veracode seguem o padrão:

```
https://api.veracode.com/{serviço}/{versão}/{recurso}
```

### APIs disponíveis

| Serviço | Caminho base | Para que serve |
|---------|-------------|----------------|
| **Applications** | `/appsec/v1/applications` | Gerenciar perfis de aplicações |
| **Findings** | `/appsec/v2/applications/{guid}/findings` | Buscar vulnerabilidades encontradas |
| **Annotations** | `/appsec/v2/applications/{guid}/annotations` | Comentar e mitigar findings |
| **Sandboxes** | `/appsec/v1/applications/{guid}/sandboxes` | Ambientes de teste isolados |
| **Dynamic Analysis** | `/was/configservice/v1/analyses` | Configurar e listar análises DAST |
| **Policies** | `/appsec/v1/policies` | Consultar políticas de segurança |
| **Summary Report** | `/appsec/v2/applications/{guid}/summary_report` | Relatório resumido do último scan |
| **Identity / Auth** | `/api/authn/v2/principal` | Validar credenciais |

> **O que é um GUID?** É um identificador único no formato `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` (ex: `7336556f-9ef2-4a1c-b536-be8608822db6`). Cada aplicação no Veracode tem um GUID próprio.

---

## 6. Enviando seu Código para Análise

Esta é a parte que muitos iniciantes não encontram facilmente: **o upload do artefato usa uma API diferente da REST API**.

### As duas APIs do Veracode

O Veracode possui dois sistemas de API distintos:

| | REST API | XML Upload API |
|--|----------|----------------|
| **Base URL** | `api.veracode.com` | `analysiscenter.veracode.com` |
| **Para que serve** | Ler resultados, gerenciar apps, anotar findings | **Fazer upload de arquivos e iniciar scans** |
| **Formato de resposta** | JSON | XML |
| **Autenticação** | HMAC-SHA256 (mesma) | HMAC-SHA256 (mesma) |

> **Resumo prático:** você usa a XML API para *enviar* o código e iniciar o scan; depois usa a REST API para *ler* as vulnerabilidades encontradas.

---

### 6.1 Formatos de arquivo suportados por linguagem

Antes de fazer upload, você precisa empacotar sua aplicação no formato correto:

| Linguagem | Formato necessário | Observações |
|-----------|-------------------|-------------|
| **Java** | `.jar`, `.war`, `.ear` | Compilado com debug symbols (`-g`). Código-fonte `.java` também é aceito (build-free) |
| **Kotlin / Scala / Groovy** | `.jar`, `.war` | Mesmo requisito do Java |
| **.NET (C#, VB.NET)** | `.zip` com binários debug | Incluir arquivos `.pdb` e `.deps.json` |
| **JavaScript / TypeScript** | `.zip` com código-fonte | Excluir `node_modules` e arquivos de teste |
| **Python** | `.zip` com código-fonte | Incluir `Pipfile.lock` ou `requirements.txt` |
| **PHP** | `.zip` com código-fonte | Incluir `composer.lock` |
| **Android** | `.apk` (debug build) | |
| **COBOL / RPG** | `.zip` com fontes UTF-8 | |
| **Múltiplos arquivos** | `.zip`, `.tar`, `.tar.gz` | Não use arquivos protegidos por senha nem arquivos dentro de arquivos |

**Limite de tamanho:** até **2 GB** por upload (use `uploadlargefile.do` para arquivos grandes).

---

### 6.2 Opção 1 — Upload via XML API (scan de política completo)

Este é o caminho para um scan oficial que avalia sua aplicação contra a política de segurança da organização.

**Passo 1 — Criar o perfil da aplicação** (se ainda não existir)

Use a REST API como descrito na seção 8.3, ou via XML:
```
POST https://analysiscenter.veracode.com/api/5.0/createapp.do
  app_name=MeuApp
  business_criticality=High
```

**Passo 2 — Fazer o upload do arquivo**

```
POST https://analysiscenter.veracode.com/api/5.0/uploadfile.do
  app_id=12345
  file=@/caminho/para/meuapp.jar
```

Para arquivos grandes (evita timeout):
```
POST https://analysiscenter.veracode.com/api/5.0/uploadlargefile.do
  app_id=12345
  file=@/caminho/para/meuapp.jar
```

**Passo 3 — Iniciar o prescan**
```
POST https://analysiscenter.veracode.com/api/5.0/beginprescan.do
  app_id=12345
  auto_scan=true
```

> Com `auto_scan=true` o scan completo inicia automaticamente após o prescan. Se preferir controle manual, omita esse parâmetro e chame `beginscan.do` depois.

**Passo 4 — Acompanhar o status**

Aguarde pelo menos **2 minutos** entre cada chamada de polling:
```
GET https://analysiscenter.veracode.com/api/5.0/getbuildinfo.do?app_id=12345
```

**Passo 5 — Ler os resultados** (via REST API)

Assim que o scan terminar, use a REST API normalmente:
```
GET https://api.veracode.com/appsec/v2/applications/{guid}/findings?violates_policy=true
```

---

### 6.3 Opção 2 — Pipeline Scan (mais rápido, ideal para CI/CD)

O Pipeline Scan é uma ferramenta mais simples para feedback rápido durante o desenvolvimento. Ele roda via linha de comando com um JAR executável.

**Requisitos:**
- Java 8 ou superior instalado
- Credenciais configuradas nas variáveis de ambiente
- Limite: **200 MB** por arquivo e **6 scans por minuto** por conta

**Instalação:**

Baixe o `pipeline-scan.jar` no portal do Veracode ou via:
```bash
curl -O https://downloads.veracode.com/securityscan/pipeline-scan-LATEST.zip
unzip pipeline-scan-LATEST.zip
```

**Exemplos de uso:**

```bash
# Scan básico de um JAR
java -jar pipeline-scan.jar \
  --veracode_api_id "$VERACODE_API_ID" \
  --veracode_api_key "$VERACODE_API_SECRET" \
  --file meuapp.jar

# Scan de um WAR com resultado salvo em arquivo
java -jar pipeline-scan.jar \
  --file meuapp.war \
  --json_output_file resultados.json

# Scan contra uma baseline (mostra apenas vulnerabilidades novas)
java -jar pipeline-scan.jar \
  --file meuapp.jar \
  --baseline_file resultados_anteriores.json
```

**Saída do Pipeline Scan:** arquivo JSON com findings, sem precisar chamar a Findings REST API.

---

### 6.4 Opção 3 — Wrapper `uploadandscan` (fluxo completo simplificado)

O `uploadandscan` é um wrapper oficial que encapsula todos os passos (criar app, upload, prescan, scan) em um único comando:

```bash
java -jar VeracodeJavaAPI.jar \
  -vid "$VERACODE_API_ID" \
  -vkey "$VERACODE_API_SECRET" \
  -action uploadandscan \
  -appname "MeuApp" \
  -createprofile true \
  -filepath "/caminho/meuapp.jar" \
  -version "v1.0.0"
```

---

### 6.5 Comparativo: qual opção usar?

| Situação | Opção recomendada |
|----------|-------------------|
| Scan oficial para compliance / auditoria | XML Upload API (Opção 1) |
| Feedback rápido no desenvolvimento | Pipeline Scan (Opção 2) |
| Automação simples sem escrever código | Wrapper `uploadandscan` (Opção 3) |
| Integração CI/CD (GitHub Actions, Jenkins) | Pipeline Scan (Opção 2) |
| Análise de dependências open source (SCA) | XML Upload API (Opção 1) |
| **Usar este projeto (veracode-mcp)** | **Servidor REST local (Opção 4)** |

---

### 6.6 Opção 4 — Usando o servidor REST deste projeto

O projeto `veracode-mcp` já encapsula toda a XML Upload API por baixo dos panos. Basta subir o servidor e chamar os endpoints `/upload/*` — sem precisar lidar com XML, HMAC manual ou multipart na mão.

**Pré-requisito:** o servidor local precisa estar rodando (veja seção 11).

#### Passo 1 — Descubra o `app_id` numérico da sua aplicação

> **Atenção:** os endpoints de upload usam o **ID numérico legado** (ex: `123456`), não o GUID. Obtenha-o assim:

```http
GET http://localhost:8000/applications/{guid}
```

Na resposta JSON, procure o campo `"id"` (número inteiro). Esse é o valor a usar nos próximos passos.

#### Passo 2 — Faça o upload do artefato

Envie o arquivo via `multipart/form-data`. O servidor detecta automaticamente se deve usar upload normal ou streaming (arquivos ≥ 100 MB):

```bash
curl -X POST "http://localhost:8000/upload/applications/123456/file" \
  -F "file=@/caminho/para/meuapp.jar"
```

Ou com sandbox:
```bash
curl -X POST "http://localhost:8000/upload/applications/123456/file?sandbox_id=78901" \
  -F "file=@meuapp.jar"
```

**Formatos aceitos:** `.jar`, `.war`, `.ear`, `.zip`, `.tar.gz`, `.apk` e outros — conforme tabela da seção 6.1.

#### Passo 3 — Inicie o prescan

Com `auto_scan=true` (padrão), o scan completo começa automaticamente após o prescan:

```bash
curl -X POST "http://localhost:8000/upload/applications/123456/prescan?auto_scan=true"
```

A resposta indica que o prescan foi submetido:
```json
{
  "buildinfo": {
    "build": {
      "analysis_unit": { "analysis_type": "Static", "status": "Prescan Submitted" }
    }
  }
}
```

#### Passo 4 — Monitore o status

Poll a cada **2 minutos**. O scan termina quando `status` for `"Results Ready"`:

```bash
curl "http://localhost:8000/upload/applications/123456/build"
```

Resposta intermediária (scan em andamento):
```json
{ "buildinfo": { "build": { "analysis_unit": { "status": "Scan In Process" } } } }
```

Resposta final (pronto para ler):
```json
{ "buildinfo": { "build": { "results_ready": "true", "analysis_unit": { "status": "Results Ready" } } } }
```

#### Passo 5 — Leia as vulnerabilidades

Agora use o GUID (não o `app_id`) na REST API para buscar os findings:

```bash
curl "http://localhost:8000/applications/{guid}/findings?violates_policy=true"
```

#### Outros endpoints de upload disponíveis

| Método | Endpoint | Para que serve |
|--------|----------|----------------|
| `GET` | `/upload/applications/{app_id}/files` | Lista arquivos enviados no build atual |
| `GET` | `/upload/applications/{app_id}/prescan-results` | Detalhes dos módulos detectados no prescan |
| `POST` | `/upload/applications/{app_id}/scan` | Inicia scan manual (só se `auto_scan=false`) |

---

## 7. Fluxo Completo de Análise (visão geral)

A análise de vulnerabilidades segue um fluxo sequencial. Veja o passo a passo:

```
┌──────────────────────────────────────────────────────────────────────┐
│                     FLUXO DE ANÁLISE VERACODE                        │
├───────────────────────────┬──────────────────────────────────────────┤
│      XML Upload API       │           REST API                       │
│  analysiscenter.veracode  │       api.veracode.com                   │
├───────────────────────────┼──────────────────────────────────────────┤
│                           │                                          │
│                           │  1. Validar credenciais                  │
│                           │     GET /api/authn/v2/principal          │
│                           │                  │                       │
│                           │                  ▼                       │
│                           │  2. Criar perfil de aplicação            │
│                           │     POST /appsec/v1/applications         │
│                           │                  │                       │
│                           │                  ▼                       │
│                           │  3. [Opcional] Criar sandbox             │
│                           │     POST /appsec/v1/applications/        │
│                           │          {guid}/sandboxes                │
│                           │                  │                       │
│  4. Empacotar artefato    │                  │                       │
│     (.jar, .war, .zip...) │                  │                       │
│             │             │                  │                       │
│             ▼             │                  │                       │
│  5. Fazer upload          │                  │                       │
│     POST uploadfile.do    │                  │                       │
│             │             │                  │                       │
│             ▼             │                  │                       │
│  6. Iniciar prescan       │                  │                       │
│     POST beginprescan.do  │                  │                       │
│     (auto_scan=true)      │                  │                       │
│             │             │                  │                       │
│             ▼             │                  │                       │
│  7. Aguardar scan         │                  │                       │
│     GET getbuildinfo.do   │                  │                       │
│     (polling a cada 2min) │                  │                       │
│             │             │                  │                       │
│             └─────────────┼──────────────────┘                       │
│                           │                  ▼                       │
│                           │  8. Buscar vulnerabilidades              │
│                           │     GET /appsec/v2/applications/         │
│                           │         {guid}/findings                  │
│                           │                  │                       │
│                           │                  ▼                       │
│                           │  9. Anotar / mitigar findings            │
│                           │     POST /appsec/v2/applications/        │
│                           │          {guid}/annotations              │
│                           │                  │                       │
│                           │                  ▼                       │
│                           │  10. Relatório resumido                  │
│                           │      GET /appsec/v2/applications/        │
│                           │          {guid}/summary_report           │
│                           │                                          │
└───────────────────────────┴──────────────────────────────────────────┘
```

---

## 8. Referência dos Endpoints Principais

### 8.1 Validar Credenciais

Sempre comece testando se suas credenciais estão funcionando.

```http
GET https://api.veracode.com/api/authn/v2/principal
```

**Resposta esperada (200 OK):**
```json
{
  "username": "seu.email@empresa.com",
  "roles": ["Results API", "Upload and Scan API"],
  ...
}
```

---

### 8.2 Listar Aplicações

Retorna todas as aplicações cadastradas no seu portfólio.

```http
GET https://api.veracode.com/appsec/v1/applications
```

**Parâmetros opcionais de filtro:**

| Parâmetro | Tipo | Exemplo | Descrição |
|-----------|------|---------|-----------|
| `name` | string | `name=MeuApp` | Filtra por nome (busca parcial) |
| `policy_compliance` | string | `policy_compliance=DID_NOT_PASS` | Filtra por status de conformidade |
| `page` | inteiro | `page=0` | Número da página (começa em 0) |
| `size` | inteiro | `size=50` | Resultados por página (máx: 500) |

**Valores de `policy_compliance`:**
- `PASSED` — passou na política de segurança
- `DID_NOT_PASS` — reprovou na política
- `NOT_ASSESSED` — ainda não foi avaliado
- `CALCULATING` — avaliação em andamento

**Exemplo de requisição com filtro:**
```
GET /appsec/v1/applications?policy_compliance=DID_NOT_PASS&page=0&size=20
```

---

### 8.3 Criar Perfil de Aplicação

Antes de escanear, você precisa de um perfil de aplicação no Veracode.

```http
POST https://api.veracode.com/appsec/v1/applications
Content-Type: application/json
```

**Body da requisição:**
```json
{
  "profile": {
    "name": "Meu Sistema de Pagamentos",
    "business_criticality": "HIGH",
    "description": "API de pagamentos do e-commerce"
  }
}
```

**Valores de `business_criticality`:**

| Valor | Significado |
|-------|-------------|
| `VERY_HIGH` | Sistemas críticos (financeiro, saúde, infraestrutura) |
| `HIGH` | Aplicações importantes para o negócio |
| `MEDIUM` | Sistemas de suporte |
| `LOW` | Ferramentas internas |
| `VERY_LOW` | Protótipos ou POCs |

**Resposta (201 Created):** contém o `guid` da aplicação, que você usará em todas as chamadas seguintes.

---

### 8.4 Buscar Vulnerabilidades (Findings)

Este é o endpoint mais importante para análise de segurança.

```http
GET https://api.veracode.com/appsec/v2/applications/{app_guid}/findings
```

**Parâmetros de filtro:**

| Parâmetro | Tipo | Valores possíveis | Descrição |
|-----------|------|-------------------|-----------|
| `scan_type` | string | `STATIC`, `DYNAMIC`, `MANUAL`, `SCA` | Tipo de scan |
| `severity` | inteiro | `0` a `5` | Nível de severidade exato |
| `severity_gte` | inteiro | `0` a `5` | Severidade mínima (maior ou igual) |
| `violates_policy` | boolean | `true`, `false` | Apenas findings que violam a política |
| `cwe` | inteiro | ex: `89` | Filtra por ID do CWE |
| `status` | string | `OPEN`, `CLOSED` | Status do finding |
| `context` | string | GUID do sandbox | Busca findings de um sandbox específico |
| `page` | inteiro | `0`, `1`, `2`... | Paginação |
| `size` | inteiro | máx `500` | Resultados por página |

> **Atenção:** Não é possível buscar findings do tipo `SCA` junto com outros tipos em uma mesma requisição. Use chamadas separadas.

**Exemplos práticos:**

```bash
# Buscar apenas vulnerabilidades críticas (severidade 4 e 5)
GET /appsec/v2/applications/{guid}/findings?severity=4
GET /appsec/v2/applications/{guid}/findings?severity=5

# Buscar apenas findings que reprovam na política de segurança
GET /appsec/v2/applications/{guid}/findings?violates_policy=true

# Buscar somente vulnerabilidades de análise estática abertas
GET /appsec/v2/applications/{guid}/findings?scan_type=STATIC&status=OPEN

# Buscar findings de um sandbox (ambiente de desenvolvimento)
GET /appsec/v2/applications/{guid}/findings?context={sandbox_guid}
```

---

### 8.5 Anotar um Finding (Mitigar ou Comentar)

Após revisar uma vulnerabilidade, você pode documentar a decisão tomada.

```http
POST https://api.veracode.com/appsec/v2/applications/{app_guid}/annotations
Content-Type: application/json
```

**Body da requisição:**
```json
{
  "issue_list": "42",
  "action": "COMMENT",
  "comment": "Revisado pelo time de segurança — confirmar na próxima sprint"
}
```

> Para anotar múltiplos findings de uma vez, separe os IDs por vírgula em `issue_list`:  
> `"issue_list": "42,43,44"`

**Ações disponíveis:**

| Ação | Significado |
|------|-------------|
| `COMMENT` | Adiciona um comentário interno (não aparece em relatórios) |
| `APPDESIGN` | A lógica da aplicação já trata o risco |
| `OSENV` | Controle do sistema operacional mitiga o risco |
| `NETENV` | Controle de rede mitiga o risco (ex: firewall) |
| `FP` | Falso positivo — Veracode identificou incorretamente |
| `LIBRARY` | A responsabilidade é do mantenedor da biblioteca |
| `ACCEPTRISK` | A organização aceita o risco conscientemente |
| `APPROVED` | Aprovação formal de uma mitigação proposta |
| `REJECTED` | Rejeição de uma mitigação proposta |

---

### 8.6 Ver Status do Scan (REST API)

```http
GET https://api.veracode.com/appsec/v1/applications/{app_guid}/scans?size=1
```

Retorna o scan mais recente e seu status atual.

---

### 8.7 Relatório Resumido

```http
GET https://api.veracode.com/appsec/v2/applications/{app_guid}/summary_report
```

Para relatório de um sandbox específico:
```
GET /appsec/v2/applications/{app_guid}/summary_report?context={sandbox_guid}
```

### 8.8 Upload de Artefato (via servidor local)

> Estes endpoints são expostos pelo servidor `rest_api.py` deste projeto.  
> Usam **`app_id` numérico legado** — obtenha-o em `GET /applications/{guid}` → campo `"id"`.

**Fazer upload do arquivo:**
```http
POST http://localhost:8000/upload/applications/{app_id}/file
Content-Type: multipart/form-data

file: <binário do artefato>
```

Parâmetros de query opcionais: `sandbox_id` (inteiro), `save_as` (string).

**Iniciar prescan:**
```http
POST http://localhost:8000/upload/applications/{app_id}/prescan?auto_scan=true
```

| Parâmetro | Padrão | Descrição |
|-----------|--------|-----------|
| `auto_scan` | `true` | Inicia scan completo automaticamente após prescan |
| `sandbox_id` | — | ID numérico do sandbox (opcional) |
| `scan_all_nonfatal_top_level_modules` | `false` | Inclui módulos com erros não-fatais |

**Consultar status do build:**
```http
GET http://localhost:8000/upload/applications/{app_id}/build
```

Valores do campo `status` na resposta:

| Status | Significado |
|--------|-------------|
| `Prescan Submitted` | Prescan enfileirado |
| `Prescan In Process` | Prescan em andamento |
| `Scan In Process` | Scan SAST em execução |
| `Results Ready` | ✅ Scan concluído — já pode buscar findings |
| `No Modules Defined` | Nenhum módulo detectado — verifique o artefato |
| `Incomplete` | Scan incompleto — verifique os erros |

**Listar arquivos enviados:**
```http
GET http://localhost:8000/upload/applications/{app_id}/files
```

**Detalhes dos módulos detectados no prescan:**
```http
GET http://localhost:8000/upload/applications/{app_id}/prescan-results
```

**Iniciar scan manualmente** (somente quando `auto_scan=false` foi usado):
```http
POST http://localhost:8000/upload/applications/{app_id}/scan?scan_all_top_level_modules=true
```

---

## 9. Entendendo os Resultados

### 9.1 Níveis de Severidade

O Veracode classifica cada vulnerabilidade em 6 níveis:

| Nível | Código | Descrição | Ação recomendada |
|-------|--------|-----------|-----------------|
| Informacional | `0` | Observações sem impacto de segurança | Revisar opcionalmente |
| Muito Baixo | `1` | Risco mínimo | Corrigir quando possível |
| Baixo | `2` | Risco baixo | Planejar correção |
| Médio | `3` | Risco moderado | Corrigir em breve |
| Alto | `4` | Risco significativo | Corrigir com urgência |
| Muito Alto | `5` | Risco crítico | Corrigir imediatamente |

> **Regra geral:** Priorize sempre os níveis 4 e 5 que violam a política (`violates_policy: true`). São esses que geralmente bloqueiam o deployment.

### 9.2 O que é um CWE?

**CWE** (Common Weakness Enumeration) é um identificador padrão internacional para tipos de vulnerabilidades. Cada finding do Veracode tem um CWE associado.

Exemplos dos CWEs mais comuns:

| CWE | Nome | Exemplo de código vulnerável |
|-----|------|------------------------------|
| CWE-89 | SQL Injection | `"SELECT * FROM users WHERE id=" + userId` |
| CWE-79 | Cross-Site Scripting (XSS) | Renderizar input do usuário sem escape |
| CWE-22 | Path Traversal | Usar input do usuário em caminhos de arquivo |
| CWE-798 | Hard-coded Credentials | `password = "admin123"` no código |
| CWE-327 | Algoritmo Criptográfico Fraco | Usar MD5 ou SHA-1 para senhas |

### 9.3 Estrutura de um Finding na resposta JSON

```json
{
  "issue_id": 42,
  "scan_type": "STATIC",
  "violates_policy": true,
  "finding_status": {
    "status": "OPEN",
    "resolution_status": "UNRESOLVED"
  },
  "finding_details": {
    "severity": 4,
    "cwe": {
      "id": 89,
      "name": "Improper Neutralization of Special Elements used in an SQL Command"
    },
    "file_path": "src/controllers/UserController.java",
    "file_line_number": 142,
    "procedure": "getUserById"
  }
}
```

**O que cada campo significa:**

| Campo | Significado |
|-------|-------------|
| `issue_id` | ID único do finding — use este ao anotar |
| `scan_type` | Tipo de scan que encontrou a falha |
| `violates_policy` | Se `true`, esta falha pode bloquear seu deployment |
| `finding_details.severity` | Nível de 0 a 5 |
| `finding_details.file_path` | Arquivo onde a vulnerabilidade está |
| `finding_details.file_line_number` | Linha do código vulnerável |
| `finding_details.procedure` | Função/método onde está a falha |

---

## 10. Boas Práticas

### Segurança das credenciais
- **Nunca** suba as credenciais para repositórios Git
- Use variáveis de ambiente ou cofres de segredos (AWS Secrets Manager, HashiCorp Vault, Azure Key Vault)
- Para CI/CD, use os secrets do pipeline (GitHub Actions Secrets, GitLab CI Variables, etc.)
- Renove as credenciais antes de vencerem (validade padrão: 365 dias)
- Use contas de API dedicadas (não pessoais) para automações

### Uso eficiente da API
- **Respeite os limites de taxa:** se receber HTTP `429`, aguarde o tempo indicado no cabeçalho `Retry-After` antes de tentar novamente
- **Implemente retry com espera:** em caso de falha de rede, tente no máximo 5 vezes com intervalo progressivo
- **Ao verificar status de scan:** aguarde pelo menos **2 minutos** entre cada chamada de polling
- **Use paginação:** prefira chamadas com `size=500` e itere pelas páginas em vez de fazer muitas chamadas pequenas
- **Filtre na origem:** use os parâmetros de filtro da API em vez de baixar todos os dados e filtrar localmente

### Antes de ir para produção
- Teste todos os scripts em um ambiente não-produtivo primeiro
- Configure seus scripts para retornar código de erro não-zero em caso de falha
- Verifique o status do serviço em `status.veracode.com` antes de rodar pipelines críticos

---

## 11. Dicas para Iniciantes

### Por onde começar?

**Só ler resultados de scans já existentes:**

1. Valide credenciais → `GET /auth/validate`
2. Liste aplicações → `GET /applications` → copie o `guid`
3. Busque findings → `GET /applications/{guid}/findings?violates_policy=true`

**Enviar seu projeto para ser analisado (fluxo completo):**

```
1. GET  /auth/validate                              → confirma credenciais
2. POST /applications                               → cria o perfil (guarde o "guid" e o "id")
3. POST /upload/applications/{id}/file              → envia o .jar/.war/.zip
4. POST /upload/applications/{id}/prescan           → inicia análise (auto_scan=true)
5. GET  /upload/applications/{id}/build             → repita a cada 2 min até status="Results Ready"
6. GET  /applications/{guid}/findings               → lê as vulnerabilidades encontradas
7. POST /applications/{guid}/annotations            → documenta decisões sobre cada finding
8. GET  /applications/{guid}/summary-report         → relatório executivo
```

### Usando este projeto para testar

Este repositório já tem um servidor REST pronto. Para iniciantes, é a forma mais fácil de explorar:

```bash
# 1. Instale as dependências
pip install "veracode-mcp[rest]"

# 2. Configure suas credenciais
export VERACODE_API_ID="seu_id"
export VERACODE_API_SECRET="seu_secret"

# 3. Suba o servidor
uvicorn veracode_mcp.rest_api:app --host 0.0.0.0 --port 8000

# 4. Acesse a documentação interativa no navegador
# http://localhost:8000/docs
```

A interface em `http://localhost:8000/docs` (Swagger UI) permite testar todos os endpoints diretamente pelo navegador, sem precisar escrever código.

### Erros comuns e como resolver

| Código HTTP | Causa provável | Solução |
|-------------|---------------|---------|
| `401 Unauthorized` | Credenciais inválidas ou expiradas | Verifique as variáveis de ambiente e renove as credenciais se necessário |
| `403 Forbidden` | Seu usuário não tem o papel necessário | Solicite ao administrador o papel adequado |
| `404 Not Found` | GUID incorreto ou recurso não existe | Confirme o GUID usando a lista de aplicações |
| `429 Too Many Requests` | Limite de requisições atingido | Aguarde o tempo indicado no cabeçalho `Retry-After` |
| `502 Bad Gateway` | Erro ao chamar a API do Veracode | Verifique sua conexão e o status do serviço |

### Glossário

| Termo | Significado |
|-------|-------------|
| **GUID** | Identificador único de 36 caracteres usado pela REST API (ex: `7336556f-9ef2-4a1c-b536-be8608822db6`) |
| **app_id (legado)** | Identificador numérico inteiro usado pela XML Upload API (ex: `123456`). Diferente do GUID. Obtido no campo `"id"` de `GET /applications/{guid}` |
| **Finding** | Uma vulnerabilidade encontrada pelo scan |
| **Prescan** | Validação inicial do artefato enviado — detecta módulos e verifica compatibilidade antes do scan completo |
| **Sandbox** | Ambiente de desenvolvimento isolado, separado do scan de política |
| **Policy Scan** | Scan oficial que avalia se a aplicação passa na política de segurança |
| **Pipeline Scan** | Scan rápido integrado ao CI/CD para feedback imediato ao desenvolvedor |
| **CWE** | Common Weakness Enumeration — padrão de classificação de vulnerabilidades |
| **HMAC** | Hash-based Message Authentication Code — método de autenticação das APIs |
| **Annotation** | Registro de decisão sobre um finding (comentário, mitigação, aprovação) |
| **XML Upload API** | API legada em `analysiscenter.veracode.com` usada exclusivamente para upload de artefatos e controle do ciclo de scan |

---

## Fontes

- [Veracode APIs — Visão Geral](https://docs.veracode.com/r/Veracode_APIs)
- [Quickstart das REST APIs](https://docs.veracode.com/r/REST_APIs_Quickstart)
- [Gerenciando Credenciais de API](https://docs.veracode.com/r/c_api_credentials3)
- [Applications REST API](https://docs.veracode.com/r/c_apps_intro)
- [Findings REST API](https://docs.veracode.com/r/c_findings_v2_intro)
- [Exemplos da Findings API](https://docs.veracode.com/r/c_findings_v2_examples)
- [Annotations REST API](https://docs.veracode.com/r/c_rest_annotations_intro)
- [Boas Práticas de API](https://docs.veracode.com/r/About_Veracode_API_Best_Practices)
- [Summary Report REST API](https://docs.veracode.com/r/c_sum_report_gen_rest)
- [Upload XML API — Visão Geral](https://docs.veracode.com/r/c_about_upload_API)
- [Tutorial: Como escanear uma aplicação](https://docs.veracode.com/r/c_TUTOR_upload)
- [uploadfile.do](https://docs.veracode.com/r/r_uploadfile)
- [uploadlargefile.do](https://docs.veracode.com/r/r_uploadlargefile)
- [beginprescan.do](https://docs.veracode.com/r/r_beginprescan)
- [beginscan.do](https://docs.veracode.com/r/r_beginscan)
- [Requisitos de empacotamento por linguagem](https://docs.veracode.com/r/c_comp_quickref)
