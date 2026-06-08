<div align="center">

# 🏦 Banking API Security — Os 7 Pilares

**Segurança completa para APIs bancárias em Python**  
Autenticação · Autorização · TLS · Rate Limiting · Validação · Auditoria · Detecção de Fraudes

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![Open Banking](https://img.shields.io/badge/Open%20Banking-Brasil-009c3b?style=flat-square)](https://openbanking.org.br)
[![BACEN](https://img.shields.io/badge/BACEN-Compliant-002776?style=flat-square)](https://www.bcb.gov.br)
[![OWASP](https://img.shields.io/badge/OWASP-Top%205-e8442b?style=flat-square)](https://owasp.org)
[![FAPI](https://img.shields.io/badge/FAPI-2.0-8B5CF6?style=flat-square)](https://fapi.openid.net)
[![License](https://img.shields.io/badge/License-MIT-22c55e?style=flat-square)](LICENSE)

</div>

---

## 📖 Sobre o Projeto

Este repositório implementa em Python todos os pilares de segurança necessários para uma API bancária de produção, seguindo os padrões do **Banco Central do Brasil (BACEN)**, **Open Banking Brasil**, **FAPI 2.0** e **LGPD**.

> **Analogia geral:** Imagine um banco físico de altíssima segurança. Este código implementa cada camada de proteção desse banco — porteiro, cofre com duas chaves, câmeras imutáveis, detetive de fraudes e controle de fila — mas para uma API REST.

Cada módulo funciona de forma **independente** e possui fallback embutido (funciona sem Redis ou Pydantic instalados), tornando-o ideal tanto para estudo quanto para produção progressiva.

---

## 🗂️ Estrutura do Código

```
banking_api_security.py          # Script principal (1.637 linhas)
│
├── AutenticacaoMFA              # Pilar 1 — bcrypt + TOTP
├── GerenciadorJWT               # Pilar 2 — OAuth 2.0 + escopos Open Banking
├── NGINX_CONFIG_SEGURO          # Pilar 3 — TLS 1.3 + mTLS + headers
├── RateLimiter                  # Pilar 4 — Sliding Window com Redis
├── validar_cpf / validar_pix    # Pilar 5 — Validação Pydantic
├── AuditorLogger                # Pilar 6 — Logs imutáveis em cadeia de hashes
├── DetectorFraude               # Pilar 7 — Score de risco com 9 fatores
│
└── jornada_joao_mendes()        # Demo completa: login → PIX R$ 2.500
```

---

## ⚡ Início Rápido

### 1. Instalar dependências

```bash
pip install bcrypt pyotp pyjwt redis pydantic cryptography fastapi uvicorn
```

> O script funciona **sem** Redis e Pydantic instalados — faz fallback em memória e avisa as libs faltantes.

### 2. Executar a demo completa

```bash
# Jornada do João Mendes: login → JWT → rate limit → PIX aprovado
python banking_api_security.py 1

# Menu interativo
python banking_api_security.py
```

### 3. Executar módulos específicos

```bash
python banking_api_security.py 2   # MFA isolado
python banking_api_security.py 3   # Rate Limiting
python banking_api_security.py 4   # Detecção de Fraude
python banking_api_security.py 5   # Validação CPF e PIX
python banking_api_security.py 6   # Checklist OWASP
python banking_api_security.py 7   # Glossário (22 termos)
python banking_api_security.py 8   # Config Nginx
python banking_api_security.py 0   # Tudo de uma vez
```

---

## 🏛️ Os 7 Pilares em Detalhe

### 🔑 Pilar 1 — Autenticação MFA

> **Analogia:** Um cofre que exige duas chaves ao mesmo tempo — a do cliente e a do gerente. Perder uma não compromete o cofre.

Implementa autenticação em dois fatores com `bcrypt` e `TOTP`:

```python
auth = AutenticacaoMFA()

# Hash da senha (bcrypt, 12 rounds — ~250ms intencionalmente)
hash_bd = auth.hash_senha("MinhaSenha@Forte!")

# Gerar segredo TOTP para o Google Authenticator
segredo = auth.gerar_segredo_totp()
uri_qr  = auth.gerar_uri_qrcode(segredo, "joao@banco.com")

# Fluxo completo MFA
resultado = auth.fluxo_completo_mfa(
    email="joao@banco.com",
    senha_digitada="MinhaSenha@Forte!",
    hash_senha_bd=hash_bd,
    segredo_totp=segredo,
    codigo_totp="482031"   # do Google Authenticator
)
# resultado["autenticado"] → True/False
```

**Tabela de fatores suportados:**

| Fator | Tipo | Implementação | Resistência |
|-------|------|---------------|-------------|
| Senha | Conhecimento | bcrypt rounds=12 | Média |
| TOTP 6 dígitos | Posse | pyotp (RFC 6238) | Alta |
| SMS OTP | Posse | (extensível) | Baixa (SIM swap) |
| Biometria | Inerência | (extensível) | Muito Alta |
| Hardware Token | Posse | (extensível) | Máxima |

Por que `bcrypt` e não `MD5` ou `SHA-256`?

- MD5 quebra em **segundos** com GPU; bcrypt leva **anos**
- Inclui `salt` automático — senhas iguais geram hashes diferentes
- Custo ajustável conforme hardware evolui (`rounds=12` → ~250ms/verificação)

---

### 🪪 Pilar 2 — Autorização: OAuth 2.0 + JWT

> **Analogia:** Um crachá de visitante com foto, cargo, data de validade e tinta invisível que só o banco consegue criar. Qualquer segurança pode ler, ninguém consegue falsificar.

```python
jwt_mgr = GerenciadorJWT(chave_secreta="segredo_256bits")

# Criar token com escopos do Open Banking
token, payload = jwt_mgr.criar_token(
    user_id="usr_52998224725",
    escopos=[EscopoBancario.CONTAS_LER, EscopoBancario.PAGAMENTOS_ESC],
    duracao_minutos=15   # FAPI: máx 15 min para pagamentos
)

# Validar e extrair claims em qualquer endpoint
resultado = jwt_mgr.validar_token(token, escopos_necessarios=[EscopoBancario.PAGAMENTOS_ESC])

# Middleware declarativo por endpoint
claims = jwt_mgr.middleware_autorizacao(token, "/v1/payments/pix", [EscopoBancario.PAGAMENTOS_ESC])
```

**Escopos do Open Banking Brasileiro (BACEN):**

| Escopo | Permite |
|--------|---------|
| `openid` | Autenticação básica |
| `accounts:read` | Saldo e extrato |
| `payments:write` | Iniciar PIX/TED |
| `credit-cards:read` | Ver faturas e limite |
| `loans:read` | Consultar empréstimos |
| `investments:read` | Ver carteira |
| `consents:write` | Gerenciar consentimentos |
| `resources:read` | Listar recursos disponíveis |

**Estrutura completa do JWT bancário (FAPI):**

```json
{
  "sub": "usr_52998224725",
  "iss": "https://auth.bancoseguro.com.br",
  "aud": "https://api.bancoseguro.com.br",
  "jti": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
  "iat": 1717782000,
  "exp": 1717782900,
  "nbf": 1717781995,
  "scope": "accounts:read payments:write",
  "cpf": "***.982.247-25",
  "nivel_confianca": "LOA2",
  "cnf": { "x5t#S256": "thumbprint_certificado_mtls" }
}
```

---

### 🛡️ Pilar 3 — TLS/HTTPS

> **Analogia:** Um tubo pneumático blindado entre agências. Mesmo que alguém intercepte o tubo, só vê ruído branco. Com mTLS, o banco também exige que o sistema que envia os documentos mostre seu próprio crachá.

O script gera uma **configuração Nginx pronta para produção** com:

- TLS 1.3 exclusivo (1.0 e 1.1 desabilitados)
- mTLS para validar certificados de parceiros Open Banking
- OCSP Stapling para revogação em tempo real
- DH Parameters de 4096 bits
- Session Tickets desabilitados (Forward Secrecy)

**Headers de segurança incluídos:**

```nginx
Strict-Transport-Security  "max-age=31536000; includeSubDomains; preload"
X-Content-Type-Options     nosniff
X-Frame-Options            DENY
Referrer-Policy            strict-origin-when-cross-origin
Permissions-Policy         camera=(), microphone=(), payment=(self)
Content-Security-Policy    default-src 'none'; script-src 'self'; ...
```

Ver a configuração completa:

```bash
python banking_api_security.py 8
```

---

### ⏱️ Pilar 4 — Rate Limiting com Sliding Window

> **Analogia:** A fila com senha numerada — cada guichê atende no máximo X clientes por hora, contando sempre a última hora real. Sem truques de virada de horário.

```python
rl = RateLimiter()  # conecta Redis automaticamente

resultado = rl.verificar_limite(
    identificador="189.28.4.142",   # IP ou user_id
    endpoint="/v1/payments/pix",
    janela_segundos=3600
)

if not resultado["permitido"]:
    # Retornar HTTP 429 com headers
    headers = resultado["headers"]
    # X-RateLimit-Limit: 100
    # X-RateLimit-Remaining: 0
    # Retry-After: 36
```

**Limites por endpoint:**

| Endpoint | Por hora | Por minuto | Motivo |
|----------|----------|------------|--------|
| `/auth/login` | 10 | 3 | Anti brute-force |
| `/auth/mfa` | 5 | 2 | TOTP não se adivinha |
| `/v1/accounts` | 1.000 | 60 | Leitura normal |
| `/v1/payments/pix` | 100 | 20 | Transações críticas |
| `/v1/payments/ted` | 50 | 10 | TED mais restrito |
| `/v1/cards` | 500 | 30 | Consulta cartões |
| `/v1/loans` | 200 | 20 | Consulta crédito |
| `/v1/admin/*` | 100 | 10 | Endpoints internos |

**Por que Sliding Window e não Fixed Window?**

Fixed Window permite burst: 100 req às `23:59:59` + 100 req às `00:00:00` = **200 req em 2 segundos**. Sliding Window olha sempre a última hora real — sem brechas.

---

### ✅ Pilar 5 — Validação de Dados

> **Analogia:** O caixa que confere cada cédula uma por uma. Não aceita CPF com dígito errado, chave PIX inválida ou valor negativo.

```python
# Validação de CPF com algoritmo da Receita Federal
validar_cpf("529.982.247-25")   # True
validar_cpf("111.111.111-11")   # False (todos iguais)
validar_cpf("123.456.789-09")   # False (dígito errado)

# Validação de chave PIX (todos os 5 tipos)
validar_chave_pix("joao@email.com")          # {"valido": True, "tipo": "EMAIL"}
validar_chave_pix("+5511999999999")          # {"valido": True, "tipo": "TELEFONE"}
validar_chave_pix("529.982.247-25")          # {"valido": True, "tipo": "CPF"}
validar_chave_pix("7e9e86b8-...-ae3f...")   # {"valido": True, "tipo": "EVP"}

# Schema Pydantic completo com todas as validações
pix = TransacaoPIX(
    chave_pix_destino="destino@banco.com",
    valor=2500.00,
    descricao="Aluguel outubro",
    cpf_pagador="52998224725"
)
# Valida: chave PIX + CPF + limite noturno + sanitização de HTML
```

---

### 📷 Pilar 6 — Logs e Auditoria Imutável

> **Analogia:** Câmeras de segurança cujos vídeos ficam em servidores que ninguém no banco pode apagar — nem o diretor. Cada gravação guarda a impressão digital da anterior. Adultera uma? Todas as seguintes ficam com impressão errada.

```python
auditor = AuditorLogger()

# Registrar qualquer evento com contexto
auditor.registrar(
    tipo=TipoEvento.PIX_APROVADO,
    ip="189.28.4.142",
    endpoint="/v1/payments/pix",
    resultado="SUCCESS",
    user_id="52998224725",
    contexto={"valor": 2500.00, "score_risco": 12}
)

# Verificar se a cadeia foi adulterada
resultado = auditor.verificar_integridade()
# {"integro": True, "total_eventos": 47}
```

**Tipos de eventos disponíveis:**

| Categoria | Exemplos |
|-----------|---------|
| Autenticação | `AUTH.LOGIN.SUCCESS`, `AUTH.MFA.FAILURE`, `AUTH.LOGOUT` |
| Pagamentos | `PAYMENT.PIX.APPROVED`, `PAYMENT.PIX.REJECTED`, `PAYMENT.TED.INITIATED` |
| Segurança | `SECURITY.FRAUD.DETECTED`, `SECURITY.RATE_LIMIT.EXCEEDED`, `SECURITY.ACCESS.DENIED` |
| Dados | `DATA.READ`, `DATA.WRITE`, `DATA.DELETE` |
| LGPD | `LGPD.CONSENT.GIVEN`, `LGPD.DATA.EXPORTED`, `LGPD.DATA.ANONYMIZED` |

Cada evento gera um **hash SHA-256** encadeado (blockchain-lite):

```
GENESIS → hash_evento_1 → hash_evento_2 → hash_evento_N
```

Qualquer adulteração em qualquer evento quebra todos os hashes subsequentes.

---

### 🕵️ Pilar 7 — Detecção de Fraudes

> **Analogia:** Um detetive experiente que acumula "fichas vermelhas". Não sabe exatamente quando haverá fraude, mas reconhece padrões: PIX de R$ 45.000 às 3h da manhã de um IP russo, para uma conta criada ontem.

```python
detector = DetectorFraude()

analise = detector.analisar_transacao(
    user_id="52998224725",
    valor=45000,
    chave_destino="destino@pix.com",
    ip="185.220.101.1",
    hora=3,                        # 3h da manhã
    media_historica=200,           # cliente costuma fazer R$200
    pais_atual="RU",               # IP russo
    pais_usual="BR",
    usando_vpn=True,
    conta_destino_dias=2,          # conta criada há 2 dias
    transacoes_ultimos_10min=8
)

# analise["score_risco"]     → 95
# analise["nivel_risco"]     → "CRITICO"
# analise["acao_recomendada"]→ "BLOQUEAR"
# analise["fatores_detectados"] → ["HORARIO_INCOMUM", "GEO_ANOMALIA", ...]
```

**Tabela de fatores e pontuações:**

| Fator | Pontos | Quando dispara |
|-------|--------|----------------|
| Horário incomum (22h-6h) | +15 | Período noturno |
| Anomalia geográfica | +25 | País diferente do habitual |
| Valor anômalo | +20 | Mais de 5× a média histórica |
| Frequência alta | +20 | Mais de 5 transações em 10 min |
| Conta destino nova | +10 | Conta criada há menos de 7 dias |
| Dispositivo novo | +15 | Primeiro acesso neste device |
| Múltiplas falhas de auth | +20 | 3+ tentativas falhas |
| VPN/Tor detectado | +30 | IP de VPN ou rede Tor |
| Valor redondo repetido | +5 | Ex: R$ 5.000 exatos múltiplas vezes |

| Score | Nível | Ação |
|-------|-------|------|
| 0–24 | BAIXO | Aprovar |
| 25–44 | MÉDIO | MFA adicional |
| 45–69 | ALTO | Revisão manual |
| 70–100 | CRÍTICO | Bloquear |

---

## 🗺️ Modelos Arquiteturais

### API Gateway Pattern

```
Cliente
  │
  ▼
[API Gateway]  ← Auth · Rate Limit · TLS termination · Logs
  │
  ├──► [Auth Service]     /auth/login · /auth/mfa · /auth/refresh
  ├──► [Accounts Service] /v1/accounts
  ├──► [Payments Service] /v1/payments/pix · /v1/payments/ted
  ├──► [Cards Service]    /v1/cards
  └──► [Loans Service]    /v1/loans
```

> **Analogia:** A recepção central do banco que direciona cada cliente ao andar certo — sem deixar ninguém subir de elevador sem crachá.

### Zero Trust Architecture

> "Nunca confie, sempre verifique" — mesmo dentro da rede interna, tudo é autenticado. A sala do cofre tem sua própria verificação, mesmo para funcionários.

### Event-Driven Security

```
Fraude detectada
  → Bloquear conta (automático)
  → Notificar cliente (SMS/email)
  → Alertar equipe de compliance
  → Registrar em auditoria imutável
  → Abrir ticket de investigação
```

---

## 🧳 A Jornada do João Mendes (Demo Completa)

São 14h. João está em São Paulo, no celular de sempre. Quer pagar R$ 2.500 de aluguel via PIX. Acompanhe cada camada de segurança:

```
✅ ETAPA 1 — Login MFA
   Fator 1 (bcrypt): senha verificada
   Fator 2 (TOTP):   código 6 dígitos válido
   → Autenticado com sucesso

✅ ETAPA 2 — JWT emitido
   Escopos: accounts:read payments:write payments:read
   Expira em: 15 minutos (FAPI compliant)

✅ ETAPA 3 — Rate Limiting
   Requisições nesta hora: 1/100 ✅

✅ ETAPA 4 — Autorização
   JWT válido + escopo payments:write presente ✅

✅ ETAPA 5 — Validação dos Dados
   Chave PIX (email): válida ✅
   CPF do pagador:    válido ✅
   Valor R$ 2.500:    dentro do limite diurno ✅

✅ ETAPA 6 — Score de Fraude
   Score: 0/100 — nenhum fator suspeito ✅
   Hora normal, IP brasileiro, valor próximo à média

✅ ETAPA 7 — PIX Aprovado + Auditoria
   Transação registrada com hash encadeado
   Integridade dos logs: íntegra ✅
```

```bash
python banking_api_security.py 1
```

---

## 📋 Checklist Pré-Produção (15 itens)

**Autenticação & Autorização**
- [ ] MFA obrigatório para login e operações de pagamento
- [ ] JWT com expiração ≤ 15 min para endpoints de pagamento
- [ ] Refresh tokens com rotação (invalidar o anterior ao usar o novo)
- [ ] PKCE implementado nos fluxos OAuth (evita interceptação do código)
- [ ] Escopos granulares — princípio do menor privilégio

**Transporte & Infraestrutura**
- [ ] TLS 1.3 mínimo; TLS 1.0 e 1.1 desabilitados
- [ ] mTLS em endpoints críticos (PIX, TED, admin)
- [ ] Headers de segurança: HSTS, CSP, X-Frame-Options
- [ ] Segredos em cofre (HashiCorp Vault, AWS Secrets Manager) — nunca em `.env`

**Validação & Proteção**
- [ ] Validação server-side em todos os inputs (Pydantic/Joi)
- [ ] Rate limiting em todos os endpoints com limites diferenciados
- [ ] Parameterized queries — nunca f-string em SQL
- [ ] Sanitização de output (evitar XSS em respostas JSON)

**Auditoria & Resposta**
- [ ] Logs de auditoria imutáveis com retenção ≥ 5 anos (BACEN)
- [ ] Plano de resposta a incidentes documentado e testado

---

## 🚨 OWASP Top 5 para APIs Financeiras

| # | Vulnerabilidade | Exemplo no código |
|---|-----------------|-------------------|
| 1 | **Broken Object Level Authorization** | `middleware_autorizacao()` filtra por `user_id` do JWT |
| 2 | **Broken Authentication** | bcrypt rounds=12, MFA obrigatório, JWT com `exp` |
| 3 | **Excessive Data Exposure** | CPF mascarado no JWT (`***.982.247-25`) |
| 4 | **Lack of Rate Limiting** | `RateLimiter` com Sliding Window por IP e endpoint |
| 5 | **Injection** | Pydantic sanitiza HTML/SQL; validação de tipos estritos |

---

## 🔮 Melhorias Planejadas

| Melhoria | Impacto | Prioridade |
|----------|---------|------------|
| Trocar HS256 → **RS256** (par RSA) | Separar quem assina de quem verifica | 🔴 Alta |
| `datetime.timezone.utc` (Python 3.12+) | Compatibilidade futura | 🟡 Média |
| **Token blacklist** com Redis | Logout imediato, revogação real | 🔴 Alta |
| **PKCE** no fluxo OAuth | Obrigatório no FAPI 2.0 | 🔴 Alta |
| **ML no detector de fraude** (XGBoost) | Captura padrões além das regras fixas | 🟡 Média |
| Redis Cluster para Rate Limiting | Suporte a múltiplos pods/processos | 🟡 Média |
| **HashiCorp Vault** para segredos | Segredos fora do código-fonte | 🔴 Alta |
| Pydantic v2 (`@field_validator`) | 5–50× mais rápido na validação | 🟢 Baixa |
| Ingestão SIEM (Splunk/Elastic) | Monitoramento em tempo real | 🟡 Média |
| Testes unitários (pytest) | Cobertura >90% de cada pilar | 🟡 Média |

---

## 📚 Glossário Técnico

<details>
<summary>22 termos essenciais — clique para expandir</summary>

| Termo | Definição |
|-------|-----------|
| **OAuth 2.0** | Protocolo de delegação de autorização. Permite que João autorize o app X a acessar o banco Y sem dar a senha. Como dar uma chave cópia da porta de serviço, não a chave mestra. |
| **JWT** | JSON Web Token. Crachá digital assinado criptograficamente com identidade e permissões. Não exige consulta ao banco de dados a cada requisição. |
| **FAPI** | Financial-grade API. Extensão do OAuth mais rigorosa para serviços financeiros — obriga PKCE, mTLS e tokens de vida curta. |
| **mTLS** | Mutual TLS. Ambos cliente e servidor apresentam certificados X.509. Garante identidade nas duas pontas. |
| **PKCE** | Proof Key for Code Exchange. Proteção adicional no OAuth para apps móveis. Evita interceptação do código de autorização. |
| **LGPD** | Lei Geral de Proteção de Dados (Lei 13.709/2018). Equivalente brasileiro ao GDPR. Bancos precisam de consentimento explícito e devem permitir portabilidade. |
| **TOTP** | Time-based One-Time Password. Código de 6 dígitos que muda a cada 30 segundos. Algoritmo HMAC com horário atual como input. |
| **bcrypt** | Função de hash projetada para senhas — lenta de propósito (custo ajustável). Inclui salt automático. |
| **Sliding Window** | Algoritmo de rate limiting que considera a última N horas/minutos reais. Evita bursts que o Fixed Window permite. |
| **Open Banking** | Sistema regulado pelo BACEN que permite compartilhamento de dados financeiros entre instituições, com consentimento do cliente. |
| **PIX** | Sistema de pagamentos instantâneos do Banco Central. Disponível 24/7, liquidação em até 10 segundos. |
| **BACEN** | Banco Central do Brasil. Regulador do sistema financeiro que define regras para Open Banking, PIX e segurança de APIs. |
| **LOA** | Level of Assurance. Nível de confiança da autenticação: LOA1=senha simples, LOA2=MFA, LOA3=biometria+hardware token. |
| **Zero Trust** | Modelo onde nenhuma rede ou usuário é confiado por padrão — tudo é autenticado e autorizado, mesmo internamente. |
| **API Gateway** | Ponto de entrada único para todas as APIs. Centraliza auth, rate limit, logs e TLS termination. |
| **OWASP** | Open Web Application Security Project. Publica o Top 10 de vulnerabilidades mais críticas em aplicações web. |
| **Forward Secrecy** | Propriedade do TLS onde comprometer a chave privada hoje não decripta tráfego passado. Chaves de sessão são efêmeras. |
| **HSTS** | HTTP Strict Transport Security. Header que força HTTPS por pelo menos 1 ano no browser. |
| **OCSP Stapling** | Verifica revogação de certificados TLS sem o cliente consultar a CA. Mais rápido e privado. |
| **Idempotency Key** | UUID enviado em cada requisição de pagamento. Permite ignorar retentativas duplicadas com segurança. |
| **EVP** | Endereço Virtual de Pagamento. Chave PIX aleatória em formato UUID — não revela dados pessoais do titular. |
| **Rate Limiting** | Controle de quantas requisições um cliente pode fazer por período. Protege contra brute force, DDoS e scraping. |

</details>

---

## 🏗️ Serviços Bancários Cobertos

| Serviço | Endpoint | Escopos | MFA | Rate Limit/h |
|---------|----------|---------|-----|-------------|
| Autenticação | `/auth` | — | ✅ | 10 |
| Contas | `/v1/accounts` | `accounts:read` | — | 1.000 |
| PIX | `/v1/payments/pix` | `payments:write` | ✅ | 100 |
| TED | `/v1/payments/ted` | `payments:write` | ✅ | 50 |
| Cartões | `/v1/cards` | `credit-cards:read` | — | 500 |
| Crédito | `/v1/loans` | `loans:read` | — | 200 |
| LGPD/Open Finance | `/v1/privacy` | `consents:write` | ✅ | 50 |

---

## 📦 Dependências

| Biblioteca | Uso | Obrigatória |
|------------|-----|-------------|
| `bcrypt` | Hash seguro de senhas | Recomendada |
| `pyotp` | Geração e verificação de TOTP | Recomendada |
| `pyjwt` | Criação e validação de JWT | Recomendada |
| `redis` | Rate limiting distribuído | Opcional (fallback em memória) |
| `pydantic` | Validação de schemas | Opcional (fallback manual) |
| `cryptography` | Suporte a operações TLS/RSA | Opcional |
| `fastapi` | Framework web (integração) | Opcional |

Todas as dependências têm **fallback embutido** — o script funciona mesmo sem nenhuma instalada, apenas com recursos da biblioteca padrão do Python.

---

## 📄 Referências e Padrões

- [BACEN — Resolução Conjunta 1/2020 (Open Banking)](https://www.bcb.gov.br/estabilidadefinanceira/openbanking)
- [FAPI 2.0 Security Profile](https://fapi.openid.net/fapi-2-0/fapi-2-0-security-profile.html)
- [OAuth 2.0 RFC 6749](https://tools.ietf.org/html/rfc6749)
- [RFC 7519 — JWT](https://tools.ietf.org/html/rfc7519)
- [RFC 6238 — TOTP](https://tools.ietf.org/html/rfc6238)
- [OWASP API Security Top 10](https://owasp.org/www-project-api-security/)
- [LGPD — Lei 13.709/2018](http://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm)
- [NIST SP 800-63B — Digital Identity Guidelines](https://pages.nist.gov/800-63-3/sp800-63b.html)

---

## 📝 Licença

MIT © 2024 — Livre para uso educacional e comercial. Veja [LICENSE](LICENSE).

---

<div align="center">

**Feito com 🔐 para a comunidade de segurança financeira brasileira**

*Este projeto é educacional e de referência. Em produção, contrate uma auditoria de segurança especializada.*

</div>
