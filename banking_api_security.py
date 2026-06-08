"""
╔══════════════════════════════════════════════════════════════════════════════╗
║          SEGURANÇA EM API BANCÁRIA — OS 7 PILARES                          ║
║          Autenticação · Autorização · TLS · Rate Limiting                  ║
║          Validação · Auditoria · Detecção de Fraudes                       ║
╚══════════════════════════════════════════════════════════════════════════════╝

INSTALAÇÃO:
    pip install bcrypt pyotp pyjwt redis pydantic cryptography fastapi uvicorn

ANALOGIAS:
    Imagine um banco físico de luxo:
    - Autenticação  = porteiro que verifica seu documento
    - MFA           = cofre com 2 chaves (gerente + cliente)
    - JWT           = crachá com foto, cargo e validade
    - TLS/mTLS      = tubo pneumático blindado entre agências
    - Rate Limiting = fila com senha (só X pessoas por vez)
    - Validação     = caixa que confere se a nota é falsa
    - Auditoria     = câmeras que gravam TUDO, imutável
    - Fraude        = detector de comportamento suspeito
"""

# ─────────────────────────────────────────────────────────────────────────────
# IMPORTS
# ─────────────────────────────────────────────────────────────────────────────
import os
import re
import time
import json
import uuid
import hmac
import base64
import hashlib
import logging
import secrets
import datetime
from enum import Enum
from typing import Optional, List, Dict, Any, Tuple
from dataclasses import dataclass, field, asdict

# Bibliotecas externas (instalar via pip)
try:
    import bcrypt
    BCRYPT_AVAILABLE = True
except ImportError:
    BCRYPT_AVAILABLE = False
    print("[AVISO] bcrypt não instalado. Use: pip install bcrypt")

try:
    import pyotp
    PYOTP_AVAILABLE = True
except ImportError:
    PYOTP_AVAILABLE = False
    print("[AVISO] pyotp não instalado. Use: pip install pyotp")

try:
    import jwt as pyjwt
    JWT_AVAILABLE = True
except ImportError:
    JWT_AVAILABLE = False
    print("[AVISO] pyjwt não instalado. Use: pip install pyjwt")

try:
    import redis
    REDIS_AVAILABLE = True
except ImportError:
    REDIS_AVAILABLE = False
    print("[AVISO] redis não instalado. Use: pip install redis")

try:
    from pydantic import BaseModel, validator, Field
    PYDANTIC_AVAILABLE = True
except ImportError:
    PYDANTIC_AVAILABLE = False
    print("[AVISO] pydantic não instalado. Use: pip install pydantic")


# ═════════════════════════════════════════════════════════════════════════════
# PILAR 1 — AUTENTICAÇÃO MFA
# ═════════════════════════════════════════════════════════════════════════════
"""
ANALOGIA: MFA é como um cofre de banco com 2 chaves diferentes.
  Fator 1 (senha)  = chave do cliente  → algo que VOCÊ SABE
  Fator 2 (TOTP)   = chave do gerente  → algo que VOCÊ TEM (app no celular)
  Fator 3 (bio)    = impressão digital → algo que VOCÊ É

Tabela de Fatores:
┌─────────────────┬───────────────────────┬────────────────────────┐
│ Fator           │ Exemplo               │ Resistência a ataques  │
├─────────────────┼───────────────────────┼────────────────────────┤
│ Senha (bcrypt)  │ S3nha@Forte!          │ Média (phishing ok)    │
│ TOTP (6 dígitos)│ Google Authenticator  │ Alta (expira em 30s)   │
│ SMS OTP         │ Código via WhatsApp   │ Baixa (SIM swap)       │
│ Biometria       │ Face ID, digital      │ Muito Alta             │
│ Hardware Token  │ YubiKey               │ Máxima                 │
└─────────────────┴───────────────────────┴────────────────────────┘
"""

class AutenticacaoMFA:
    """
    Gerencia autenticação em múltiplos fatores.
    
    ANALOGIA: É o porteiro do banco mais rigoroso do mundo —
    ele não te deixa entrar só com o RG; quer RG + selfie ao vivo
    + código do seu celular que muda a cada 30 segundos.
    """

    @staticmethod
    def hash_senha(senha: str) -> str:
        """
        Transforma a senha em texto ilegível usando bcrypt.
        
        ANALOGIA: Imagine pegar o número da sua conta e passá-lo por
        uma máquina de picar papel industrial + misturar com areia aleatória
        (salt). Impossível reconstruir o original — só conferir.
        
        Por que bcrypt e não MD5/SHA1?
        - bcrypt é LENTO de propósito (fator de custo = 12 rounds)
        - MD5 quebra em segundos com GPU; bcrypt leva anos
        - Cada hash tem "sal" único → 2 senhas iguais, hashes diferentes
        """
        if not BCRYPT_AVAILABLE:
            # Fallback educativo (NÃO use em produção)
            salt = secrets.token_hex(16)
            return f"MOCK_HASH:{salt}:{hashlib.sha256((senha + salt).encode()).hexdigest()}"
        
        senha_bytes = senha.encode('utf-8')
        salt = bcrypt.gensalt(rounds=12)  # 12 rounds = ~250ms por verificação
        return bcrypt.hashpw(senha_bytes, salt).decode('utf-8')

    @staticmethod
    def verificar_senha(senha: str, hash_armazenado: str) -> bool:
        """Verifica senha contra o hash de forma segura (timing-safe)."""
        if not BCRYPT_AVAILABLE:
            # Simulação
            return hash_armazenado.startswith("MOCK_HASH:")
        
        try:
            return bcrypt.checkpw(senha.encode('utf-8'), hash_armazenado.encode('utf-8'))
        except Exception:
            return False

    @staticmethod
    def gerar_segredo_totp() -> str:
        """
        Gera segredo para TOTP (compartilhado uma vez, via QR Code).
        
        ANALOGIA: É como dar ao cliente uma cópia do relógio sincronizado
        do banco. Os dois olham pro relógio ao mesmo tempo e calculam
        o mesmo código de 6 dígitos. Simples e genial.
        """
        if not PYOTP_AVAILABLE:
            return base64.b32encode(secrets.token_bytes(20)).decode('utf-8')
        return pyotp.random_base32()

    @staticmethod
    def gerar_uri_qrcode(segredo: str, email: str, emissor: str = "BancoSeguro") -> str:
        """Gera URI para QR Code do Google Authenticator."""
        if not PYOTP_AVAILABLE:
            return f"otpauth://totp/{emissor}:{email}?secret={segredo}&issuer={emissor}"
        totp = pyotp.TOTP(segredo)
        return totp.provisioning_uri(name=email, issuer_name=emissor)

    @staticmethod
    def verificar_totp(segredo: str, codigo_usuario: str, janela: int = 1) -> bool:
        """
        Verifica código TOTP com janela de tolerância de ±30 segundos.
        
        ANALOGIA: Se o cliente está no elevador sem sinal e chegou com
        15 segundos de atraso, ainda aceitamos. Mas não aceitamos o
        código de ontem — esse é o "janela=1" (±1 período de 30s).
        """
        if not PYOTP_AVAILABLE:
            # Simulação: aceita "000000" como código válido
            return codigo_usuario == "000000"
        
        totp = pyotp.TOTP(segredo)
        return totp.verify(codigo_usuario, valid_window=janela)

    @staticmethod
    def fluxo_completo_mfa(
        email: str,
        senha_digitada: str,
        hash_senha_bd: str,
        segredo_totp: str,
        codigo_totp: str
    ) -> Dict[str, Any]:
        """
        Fluxo completo de autenticação MFA — como acontece na prática.
        
        Retorna resultado detalhado para auditoria.
        """
        resultado = {
            "email": email,
            "timestamp": datetime.datetime.utcnow().isoformat(),
            "fator1_ok": False,
            "fator2_ok": False,
            "autenticado": False,
            "motivo_falha": None
        }
        
        # FATOR 1: Verificar senha
        fator1 = AutenticacaoMFA.verificar_senha(senha_digitada, hash_senha_bd)
        resultado["fator1_ok"] = fator1
        
        if not fator1:
            resultado["motivo_falha"] = "SENHA_INCORRETA"
            return resultado
        
        # FATOR 2: Verificar TOTP
        # ATENÇÃO: Só verificamos o TOTP se a senha estiver correta
        # Isso evita vazar que a senha estava certa por timing de resposta
        fator2 = AutenticacaoMFA.verificar_totp(segredo_totp, codigo_totp)
        resultado["fator2_ok"] = fator2
        
        if not fator2:
            resultado["motivo_falha"] = "TOTP_INVALIDO_OU_EXPIRADO"
            return resultado
        
        resultado["autenticado"] = True
        return resultado


# ═════════════════════════════════════════════════════════════════════════════
# PILAR 2 — AUTORIZAÇÃO: OAuth 2.0 + JWT
# ═════════════════════════════════════════════════════════════════════════════
"""
ANALOGIA: Pense no JWT como um crachá de visitante do banco:
  - Tem foto (sub = quem é você)
  - Tem cargo autorizado (scopes = o que pode fazer)
  - Tem validade impressa (exp = quando expira)
  - Tem selo do banco (assinatura = não pode ser falsificado)
  - Se perder, o banco pode revogar (jti = ID único do token)

Escopos do Open Banking Brasileiro (BACEN/CMN):
┌────────────────────────────────┬──────────────────────────────────────────┐
│ Escopo                         │ O que permite                            │
├────────────────────────────────┼──────────────────────────────────────────┤
│ openid                         │ Autenticação básica                      │
│ accounts:read                  │ Visualizar saldo e extrato               │
│ payments:write                 │ Iniciar transferências/PIX                │
│ credit-cards:read              │ Ver faturas e limite                     │
│ loans:read                     │ Consultar empréstimos                    │
│ investments:read               │ Ver carteira de investimentos            │
│ consents:write                 │ Criar/revogar consentimentos             │
│ resources:read                 │ Listar recursos disponíveis              │
└────────────────────────────────┴──────────────────────────────────────────┘
"""

class EscopoBancario(str, Enum):
    OPENID          = "openid"
    CONTAS_LER      = "accounts:read"
    PAGAMENTOS_ESC  = "payments:write"
    PAGAMENTOS_LER  = "payments:read"
    CARTOES_LER     = "credit-cards:read"
    EMPRESTIMOS_LER = "loans:read"
    INVEST_LER      = "investments:read"
    CONSENTIMENTOS  = "consents:write"
    RECURSOS_LER    = "resources:read"


@dataclass
class PayloadJWT:
    """
    Estrutura completa de um JWT bancário conforme FAPI (Financial-grade API).
    
    FAPI é o padrão internacional para APIs financeiras — mais rigoroso
    que OAuth comum. Exige tokens de acesso de curta duração e binding
    do certificado mTLS ao token.
    """
    sub: str                    # Subject — ID único do usuário
    iss: str                    # Issuer — quem emitiu o token
    aud: str                    # Audience — para qual serviço
    jti: str                    # JWT ID — ID único (evita replay)
    iat: int                    # Issued At — quando foi emitido
    exp: int                    # Expiration — quando expira
    nbf: int                    # Not Before — válido a partir de
    scope: str                  # Escopos autorizados
    # Claims customizados para Open Banking Brasil
    cpf: Optional[str] = None   # CPF mascarado (***.***.***-XX)
    cnpj: Optional[str] = None  # CNPJ (para empresas)
    agencia: Optional[str] = None
    conta: Optional[str] = None
    nivel_confianca: str = "LOA2"  # Level of Assurance (LOA1-LOA3)
    cnf: Optional[Dict] = None  # Certificate thumbprint (mTLS binding)


class GerenciadorJWT:
    """
    Cria, valida e inspeciona tokens JWT para APIs bancárias.
    
    ANALOGIA: É a gráfica especializada em crachás impossíveis de falsificar.
    Usa tinta invisível (assinatura criptográfica) que só o banco consegue
    verificar, mas qualquer sistema pode ler as informações públicas.
    """

    def __init__(self, chave_secreta: str, algoritmo: str = "HS256"):
        """
        Em produção, use RS256 (par de chaves RSA) em vez de HS256.
        RS256: servidor privado assina, qualquer um verifica com chave pública.
        HS256: mesma chave para assinar e verificar (segredo compartilhado).
        """
        self.chave_secreta = chave_secreta
        self.algoritmo = algoritmo

    def criar_token(
        self,
        user_id: str,
        escopos: List[EscopoBancario],
        cpf: Optional[str] = None,
        duracao_minutos: int = 15,  # Open Banking: máx 15 min para pagamentos
        emissor: str = "https://auth.bancoseguro.com.br",
        audiencia: str = "https://api.bancoseguro.com.br"
    ) -> Tuple[str, PayloadJWT]:
        """
        Cria JWT assinado com claims completos conforme FAPI.
        
        Por que 15 minutos? 
        - Token roubado = janela de ataque limitada
        - Analogia: crachá de visitante que desativa sozinho
        """
        agora = int(time.time())
        
        payload_obj = PayloadJWT(
            sub=user_id,
            iss=emissor,
            aud=audiencia,
            jti=str(uuid.uuid4()),  # ID único — detecta replay attacks
            iat=agora,
            exp=agora + (duracao_minutos * 60),
            nbf=agora - 5,  # 5 segundos de tolerância de clock
            scope=" ".join([e.value for e in escopos]),
            cpf=cpf,
            nivel_confianca="LOA2"
        )
        
        payload_dict = {k: v for k, v in asdict(payload_obj).items() if v is not None}
        
        if not JWT_AVAILABLE:
            # Simulação de JWT sem biblioteca
            header = base64.urlsafe_b64encode(
                json.dumps({"alg": self.algoritmo, "typ": "JWT"}).encode()
            ).decode().rstrip("=")
            body = base64.urlsafe_b64encode(
                json.dumps(payload_dict).encode()
            ).decode().rstrip("=")
            sig = base64.urlsafe_b64encode(
                hmac.new(self.chave_secreta.encode(), f"{header}.{body}".encode(), hashlib.sha256).digest()
            ).decode().rstrip("=")
            return f"{header}.{body}.{sig}", payload_obj
        
        token = pyjwt.encode(payload_dict, self.chave_secreta, algorithm=self.algoritmo)
        return token, payload_obj

    def validar_token(
        self,
        token: str,
        escopos_necessarios: Optional[List[EscopoBancario]] = None,
        audiencia: str = "https://api.bancoseguro.com.br"
    ) -> Dict[str, Any]:
        """
        Valida JWT e verifica escopos.
        
        Verificações em ordem (falha rápida):
        1. Assinatura válida?
        2. Token expirado?
        3. Token ainda não válido (nbf)?
        4. Audiência correta?
        5. Escopos suficientes?
        """
        resultado = {"valido": False, "payload": None, "erro": None, "escopos_faltando": []}
        
        if not JWT_AVAILABLE:
            resultado["valido"] = True
            resultado["payload"] = {"sub": "mock_user", "scope": "accounts:read"}
            return resultado
        
        try:
            payload = pyjwt.decode(
                token,
                self.chave_secreta,
                algorithms=[self.algoritmo],
                audience=audiencia,
                options={"require": ["exp", "iat", "jti", "sub"]}
            )
            
            # Verificar escopos
            if escopos_necessarios:
                escopos_token = set(payload.get("scope", "").split())
                escopos_req = {e.value for e in escopos_necessarios}
                faltando = escopos_req - escopos_token
                
                if faltando:
                    resultado["erro"] = "ESCOPOS_INSUFICIENTES"
                    resultado["escopos_faltando"] = list(faltando)
                    return resultado
            
            resultado["valido"] = True
            resultado["payload"] = payload
            
        except pyjwt.ExpiredSignatureError:
            resultado["erro"] = "TOKEN_EXPIRADO"
        except pyjwt.InvalidAudienceError:
            resultado["erro"] = "AUDIENCIA_INVALIDA"
        except pyjwt.InvalidSignatureError:
            resultado["erro"] = "ASSINATURA_INVALIDA"
        except pyjwt.DecodeError:
            resultado["erro"] = "TOKEN_MALFORMADO"
        except Exception as e:
            resultado["erro"] = f"ERRO_DESCONHECIDO: {str(e)}"
        
        return resultado

    def middleware_autorizacao(self, token: str, endpoint: str, escopos: List[EscopoBancario]):
        """
        Middleware que todo endpoint bancário deve chamar.
        
        ANALOGIA: O segurança na porta de cada sala do banco.
        Mesma empresa, mas a sala do cofre exige autorização extra.
        """
        print(f"\n🔐 MIDDLEWARE — Verificando acesso ao endpoint: {endpoint}")
        resultado = self.validar_token(token, escopos)
        
        if not resultado["valido"]:
            raise PermissionError(
                f"Acesso negado a '{endpoint}': {resultado['erro']} "
                f"| Escopos faltando: {resultado.get('escopos_faltando', [])}"
            )
        
        print(f"   ✅ Acesso autorizado | Usuário: {resultado['payload'].get('sub')}")
        return resultado["payload"]


# ═════════════════════════════════════════════════════════════════════════════
# PILAR 3 — TLS: Configuração Nginx (gerada como string, para referência)
# ═════════════════════════════════════════════════════════════════════════════
"""
ANALOGIA: TLS é como um tubo pneumático blindado entre a agência e o
cofre central. Mesmo que alguém intercepte o tubo, só vê ruído branco.

mTLS (Mutual TLS) vai além: tanto o cliente quanto o servidor apresentam
certificados. Analogia: duas pessoas que precisam mostrar crachá uma pra
outra antes de conversar — o banco verifica você E você verifica o banco.

TLS 1.3 vs 1.2:
- Handshake em 1 round-trip (antes eram 2) → mais rápido
- Sem algoritmos fracos (RC4, 3DES eliminados)
- Forward Secrecy obrigatório → chaves passadas não comprometidas
"""

NGINX_CONFIG_SEGURO = """
# ══════════════════════════════════════════════════════
# NGINX — Configuração TLS 1.3 + mTLS para API Bancária
# ══════════════════════════════════════════════════════

server {
    listen 443 ssl http2;
    server_name api.bancoseguro.com.br;

    # ── Certificados TLS ──────────────────────────────
    ssl_certificate     /etc/ssl/certs/bancoseguro.crt;
    ssl_certificate_key /etc/ssl/private/bancoseguro.key;

    # ── Apenas TLS 1.3 (e 1.2 como fallback seguro) ──
    ssl_protocols TLSv1.2 TLSv1.3;

    # ── Ciphers seguros (sem RC4, sem 3DES, sem MD5) ──
    ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305;
    ssl_prefer_server_ciphers off;  # TLS 1.3 decide o cipher

    # ── mTLS: Validar certificado do cliente (Open Banking) ──
    ssl_client_certificate /etc/ssl/certs/open_banking_ca.crt;
    ssl_verify_client optional;  # 'on' para endpoints críticos

    # ── OCSP Stapling (revogação em tempo real) ──
    ssl_stapling on;
    ssl_stapling_verify on;

    # ── Session cache (performance sem sacrificar segurança) ──
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 1d;
    ssl_session_tickets off;  # Forward secrecy

    # ── DH Parameters (4096 bits) ──
    ssl_dhparam /etc/ssl/certs/dhparam4096.pem;

    # ═══════════════════════════════════════════════
    # HEADERS DE SEGURANÇA (Defense in Depth)
    # ═══════════════════════════════════════════════

    # Força HTTPS por 1 ano, incluindo subdomínios
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;

    # Impede que browser adivinhe Content-Type
    add_header X-Content-Type-Options nosniff always;

    # Bloqueia iframes de outros domínios (anti-clickjacking)
    add_header X-Frame-Options DENY always;

    # Controla informações enviadas no Referer
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;

    # Desativa features do browser desnecessárias
    add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=(self)" always;

    # Content Security Policy — whitelist de origens
    add_header Content-Security-Policy "default-src 'none'; script-src 'self'; connect-src 'self' https://api.bancoseguro.com.br; frame-ancestors 'none';" always;

    # Remove versão do nginx (não revele informações)
    server_tokens off;

    # ═══════════════════════════════════════════════
    # RATE LIMITING E PROXY
    # ═══════════════════════════════════════════════
    limit_req_zone $binary_remote_addr zone=api_limit:10m rate=10r/s;

    location /v1/ {
        limit_req zone=api_limit burst=20 nodelay;

        # Passar certificado mTLS como header para a aplicação
        proxy_set_header X-SSL-Client-Cert $ssl_client_escaped_cert;
        proxy_set_header X-SSL-Client-Verify $ssl_client_verify;

        proxy_pass http://backend_api;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Request-ID $request_id;
    }
}
"""


# ═════════════════════════════════════════════════════════════════════════════
# PILAR 4 — RATE LIMITING com Sliding Window
# ═════════════════════════════════════════════════════════════════════════════
"""
ANALOGIA: Rate Limiting é como uma fila com senha de banco.
A cada hora, cada guichê atende no máximo X pessoas.
Se chegar rápido demais → "Aguarde, você ultrapassou seu limite".

Sliding Window vs Fixed Window:
- Fixed Window: 100 req/hora → às 23:59:59 faz 100, às 00:00:00 mais 100 (BURST!)
- Sliding Window: sempre olha a última hora real → sem burst

Tabela de limites por endpoint:
┌─────────────────────────────┬──────────┬────────────┬──────────────────────┐
│ Endpoint                    │ Por hora │ Por minuto │ Nota                 │
├─────────────────────────────┼──────────┼────────────┼──────────────────────┤
│ /auth/login                 │ 10       │ 3          │ Anti brute-force     │
│ /auth/mfa                   │ 5        │ 2          │ TOTP não adivinha    │
│ /v1/accounts                │ 1000     │ 60         │ Leitura normal       │
│ /v1/payments/pix            │ 100      │ 20         │ Transações críticas  │
│ /v1/payments/ted            │ 50       │ 10         │ TED mais restrito    │
│ /v1/cards                   │ 500      │ 30         │ Consulta cartões     │
│ /v1/loans                   │ 200      │ 20         │ Consulta crédito     │
│ /v1/admin/*                 │ 100      │ 10         │ Endpoints admin      │
└─────────────────────────────┴──────────┴────────────┴──────────────────────┘
"""

LIMITES_POR_ENDPOINT = {
    "/auth/login":      {"por_hora": 10,   "por_minuto": 3},
    "/auth/mfa":        {"por_hora": 5,    "por_minuto": 2},
    "/v1/accounts":     {"por_hora": 1000, "por_minuto": 60},
    "/v1/payments/pix": {"por_hora": 100,  "por_minuto": 20},
    "/v1/payments/ted": {"por_hora": 50,   "por_minuto": 10},
    "/v1/cards":        {"por_hora": 500,  "por_minuto": 30},
    "/v1/loans":        {"por_hora": 200,  "por_minuto": 20},
    "/v1/admin":        {"por_hora": 100,  "por_minuto": 10},
}


class RateLimiter:
    """
    Rate Limiter com Sliding Window usando Redis.
    
    ANALOGIA: Redis é como um quadro de senhas na entrada do banco.
    Cada CPF tem seu próprio quadro que registra os horários de entrada.
    Periodicamente, apagamos os registros velhos (mais de 1 hora).
    """

    def __init__(self, host: str = "localhost", port: int = 6379, db: int = 0):
        self.redis_disponivel = False
        
        if REDIS_AVAILABLE:
            try:
                self.redis = redis.Redis(host=host, port=port, db=db, socket_timeout=1)
                self.redis.ping()
                self.redis_disponivel = True
                print("✅ Redis conectado — Rate Limiting com Sliding Window ativo")
            except Exception:
                print("⚠️  Redis indisponível — usando Rate Limiter em memória (apenas 1 processo)")
        
        # Fallback em memória (não distribuído!)
        self._memoria: Dict[str, List[float]] = {}

    def verificar_limite(
        self,
        identificador: str,       # IP ou user_id
        endpoint: str,
        janela_segundos: int = 3600,  # 1 hora padrão
    ) -> Dict[str, Any]:
        """
        Implementa Sliding Window Rate Limiting.
        
        Algoritmo:
        1. Chave = f"{ip}:{endpoint}:{janela}"
        2. Remove timestamps mais velhos que janela
        3. Conta quantos restam
        4. Se > limite → REJEITAR
        5. Caso contrário → adicionar timestamp atual e PERMITIR
        
        Retorna: {permitido, contador_atual, limite, retry_depois}
        """
        config = LIMITES_POR_ENDPOINT.get(endpoint, {"por_hora": 500, "por_minuto": 30})
        limite = config["por_hora"] if janela_segundos >= 3600 else config["por_minuto"]
        
        agora = time.time()
        chave = f"rate:{identificador}:{endpoint}:{janela_segundos}"
        janela_inicio = agora - janela_segundos

        if self.redis_disponivel:
            pipe = self.redis.pipeline()
            # Sliding window com Sorted Set:
            # - Valor = timestamp do request
            # - Score = timestamp do request
            pipe.zremrangebyscore(chave, 0, janela_inicio)          # Remove velhos
            pipe.zcard(chave)                                         # Conta atuais
            pipe.zadd(chave, {str(uuid.uuid4()): agora})             # Registra atual
            pipe.expire(chave, janela_segundos + 1)                  # TTL automático
            resultados = pipe.execute()
            contador = resultados[1]
        else:
            # Fallback em memória
            if chave not in self._memoria:
                self._memoria[chave] = []
            self._memoria[chave] = [ts for ts in self._memoria[chave] if ts > janela_inicio]
            contador = len(self._memoria[chave])
            self._memoria[chave].append(agora)

        permitido = contador < limite
        
        return {
            "permitido": permitido,
            "contador_atual": contador + 1,
            "limite": limite,
            "janela_segundos": janela_segundos,
            "retry_depois": None if permitido else int(janela_segundos / limite),
            "headers": {
                "X-RateLimit-Limit": str(limite),
                "X-RateLimit-Remaining": str(max(0, limite - contador - 1)),
                "X-RateLimit-Reset": str(int(agora + janela_segundos)),
                "Retry-After": str(int(janela_segundos / limite)) if not permitido else None
            }
        }


# ═════════════════════════════════════════════════════════════════════════════
# PILAR 5 — VALIDAÇÃO DE DADOS com Pydantic
# ═════════════════════════════════════════════════════════════════════════════
"""
ANALOGIA: O caixa do banco que verifica cada cédula nota por nota.
Não aceita CPF com dígito errado, não aceita PIX com chave inválida,
não aceita valor de R$ -100 (negativo fraudulento).

Por que validar na API e não só no frontend?
- Frontend pode ser bypassado por qualquer desenvolvedor
- Postman, curl, scripts maliciosos enviam dados diretamente
- "Defense in Depth" — múltiplas camadas de validação
"""

def validar_cpf(cpf: str) -> bool:
    """
    Valida CPF com algoritmo oficial da Receita Federal.
    
    ANALOGIA: O CPF tem dois "dígitos verificadores" no final
    que são calculados matematicamente a partir dos outros 9 dígitos.
    É como um checksum — qualquer erro no número quebra a fórmula.
    """
    cpf_limpo = re.sub(r'\D', '', cpf)
    
    if len(cpf_limpo) != 11:
        return False
    
    # CPFs com todos dígitos iguais são inválidos (ex: 111.111.111-11)
    if len(set(cpf_limpo)) == 1:
        return False
    
    def calcular_digito(cpf_parcial: str, peso_inicial: int) -> int:
        soma = sum(int(d) * p for d, p in zip(cpf_parcial, range(peso_inicial, 1, -1)))
        resto = soma % 11
        return 0 if resto < 2 else 11 - resto
    
    if int(cpf_limpo[9]) != calcular_digito(cpf_limpo[:9], 10):
        return False
    if int(cpf_limpo[10]) != calcular_digito(cpf_limpo[:10], 11):
        return False
    
    return True


def validar_chave_pix(chave: str) -> Dict[str, Any]:
    """
    Valida chave PIX conforme especificações do BACEN.
    
    Tipos de chave: CPF, CNPJ, telefone, email, EVP (aleatória)
    """
    chave = chave.strip()
    
    # CPF
    if re.match(r'^\d{11}$', re.sub(r'\D', '', chave)):
        cpf_limpo = re.sub(r'\D', '', chave)
        if len(cpf_limpo) == 11 and validar_cpf(cpf_limpo):
            return {"valido": True, "tipo": "CPF", "chave_normalizada": cpf_limpo}
    
    # CNPJ (simplificado)
    cnpj_limpo = re.sub(r'\D', '', chave)
    if len(cnpj_limpo) == 14:
        return {"valido": True, "tipo": "CNPJ", "chave_normalizada": cnpj_limpo}
    
    # Telefone: +55 11 99999-9999
    tel = re.sub(r'\D', '', chave)
    if re.match(r'^55\d{10,11}$', tel):
        return {"valido": True, "tipo": "TELEFONE", "chave_normalizada": f"+{tel}"}
    
    # Email
    if re.match(r'^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$', chave):
        return {"valido": True, "tipo": "EMAIL", "chave_normalizada": chave.lower()}
    
    # EVP (chave aleatória): UUID v4
    if re.match(r'^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$', chave.lower()):
        return {"valido": True, "tipo": "EVP", "chave_normalizada": chave.lower()}
    
    return {"valido": False, "tipo": None, "erro": "CHAVE_PIX_INVALIDA"}


# Schema Pydantic para transação PIX
if PYDANTIC_AVAILABLE:
    from pydantic import BaseModel, validator, Field
    import decimal

    class TransacaoPIX(BaseModel):
        """
        Schema completo para uma transação PIX com validações bancárias.
        
        ANALOGIA: É o formulário de transferência — mas com um funcionário
        treinado que rejeita automaticamente qualquer campo errado antes
        de sequer chegar no caixa.
        """
        chave_pix_destino: str = Field(..., description="Chave PIX do destinatário")
        valor: float = Field(..., gt=0, le=500000, description="Valor em BRL (máx R$ 500.000)")
        descricao: Optional[str] = Field(None, max_length=140, description="Descrição (max 140 chars)")
        cpf_pagador: str = Field(..., description="CPF de quem está pagando")
        tipo: str = Field("PIX", description="Tipo de transação")
        idempotency_key: str = Field(default_factory=lambda: str(uuid.uuid4()))
        
        @validator('chave_pix_destino')
        def validar_pix(cls, v):
            resultado = validar_chave_pix(v)
            if not resultado["valido"]:
                raise ValueError(f"Chave PIX inválida: {v}")
            return resultado["chave_normalizada"]
        
        @validator('cpf_pagador')
        def validar_cpf_pagador(cls, v):
            cpf_limpo = re.sub(r'\D', '', v)
            if not validar_cpf(cpf_limpo):
                raise ValueError(f"CPF inválido: {v}")
            return cpf_limpo
        
        @validator('valor')
        def validar_valor(cls, v):
            # Arredonda para 2 casas decimais (evita R$ 10.001 problemático)
            valor_arredondado = round(v, 2)
            
            # Limite noturno (21h-6h): máx R$ 1.000 (simulado)
            hora_atual = datetime.datetime.now().hour
            if 21 <= hora_atual or hora_atual < 6:
                if valor_arredondado > 1000:
                    raise ValueError(
                        f"Limite noturno excedido: R$ {valor_arredondado:.2f} > R$ 1.000,00"
                    )
            
            return valor_arredondado
        
        @validator('descricao')
        def sanitizar_descricao(cls, v):
            if v:
                # Remove tags HTML/SQL injection
                v = re.sub(r'[<>\'"`;]', '', v)
                v = v.strip()
            return v


# ═════════════════════════════════════════════════════════════════════════════
# PILAR 6 — AUDITORIA: Logger Imutável
# ═════════════════════════════════════════════════════════════════════════════
"""
ANALOGIA: As câmeras de segurança de um banco gravam tudo e os vídeos
ficam em servidores que NINGUÉM no banco pode apagar — nem o diretor.
Isso é auditoria imutável.

Por que imutável?
- Em caso de fraude ou processo judicial: evidência íntegra
- Regulatório: BACEN exige logs por no mínimo 5 anos
- Detecção de insider threat: nem o DBA pode apagar rastros

Estrutura de Evento de Auditoria:
┌──────────────────┬──────────────────────────────────────────────────┐
│ Campo            │ Descrição                                        │
├──────────────────┼──────────────────────────────────────────────────┤
│ event_id         │ UUID único — não pode haver duplicata            │
│ timestamp        │ ISO 8601 com timezone (sempre UTC)               │
│ tipo_evento      │ Enum controlado (não string livre!)              │
│ user_id          │ Quem fez a ação                                  │
│ ip_address       │ De onde veio                                     │
│ endpoint         │ O que foi acessado                               │
│ resultado        │ SUCCESS | FAILURE | BLOCKED                      │
│ dados_contexto   │ JSON com detalhes relevantes                     │
│ hash_anterior    │ Hash do evento anterior (blockchain-like)        │
└──────────────────┴──────────────────────────────────────────────────┘
"""

class TipoEvento(str, Enum):
    # Autenticação
    LOGIN_SUCESSO       = "AUTH.LOGIN.SUCCESS"
    LOGIN_FALHA         = "AUTH.LOGIN.FAILURE"
    MFA_SUCESSO         = "AUTH.MFA.SUCCESS"
    MFA_FALHA           = "AUTH.MFA.FAILURE"
    LOGOUT              = "AUTH.LOGOUT"
    TOKEN_EXPIRADO      = "AUTH.TOKEN.EXPIRED"
    
    # Pagamentos
    PIX_INICIADO        = "PAYMENT.PIX.INITIATED"
    PIX_APROVADO        = "PAYMENT.PIX.APPROVED"
    PIX_REJEITADO       = "PAYMENT.PIX.REJECTED"
    TED_INICIADO        = "PAYMENT.TED.INITIATED"
    
    # Segurança
    RATE_LIMIT_EXCEDIDO = "SECURITY.RATE_LIMIT.EXCEEDED"
    ACESSO_NEGADO       = "SECURITY.ACCESS.DENIED"
    FRAUDE_DETECTADA    = "SECURITY.FRAUD.DETECTED"
    CERT_INVALIDO       = "SECURITY.CERT.INVALID"
    
    # Dados
    DADOS_CONSULTADOS   = "DATA.READ"
    DADOS_ALTERADOS     = "DATA.WRITE"
    DADOS_DELETADOS     = "DATA.DELETE"
    
    # LGPD
    CONSENTIMENTO_DADO  = "LGPD.CONSENT.GIVEN"
    DADOS_EXPORTADOS    = "LGPD.DATA.EXPORTED"
    DADOS_ANONIMIZADOS  = "LGPD.DATA.ANONYMIZED"


@dataclass
class EventoAuditoria:
    """Representa um evento de auditoria imutável."""
    tipo_evento: TipoEvento
    user_id: Optional[str]
    ip_address: str
    endpoint: str
    resultado: str  # SUCCESS | FAILURE | BLOCKED
    dados_contexto: Dict[str, Any] = field(default_factory=dict)
    
    # Gerados automaticamente
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = field(default_factory=lambda: datetime.datetime.utcnow().isoformat() + "Z")
    hash_evento: str = field(default="")
    hash_anterior: str = field(default="")

    def __post_init__(self):
        self.hash_evento = self._calcular_hash()

    def _calcular_hash(self) -> str:
        """Hash SHA-256 do conteúdo do evento (garante integridade)."""
        conteudo = f"{self.event_id}|{self.timestamp}|{self.tipo_evento}|{self.user_id}|{self.resultado}|{self.hash_anterior}"
        return hashlib.sha256(conteudo.encode()).hexdigest()

    def para_json(self) -> str:
        return json.dumps({
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "tipo_evento": self.tipo_evento,
            "user_id": self.user_id,
            "ip_address": self.ip_address,
            "endpoint": self.endpoint,
            "resultado": self.resultado,
            "dados_contexto": self.dados_contexto,
            "hash_evento": self.hash_evento,
            "hash_anterior": self.hash_anterior
        }, ensure_ascii=False)


class AuditorLogger:
    """
    Logger de auditoria imutável com cadeia de hashes (blockchain-lite).
    
    ANALOGIA: Cada evento é uma conta de um colar de pérolas.
    Cada pérola guarda o hash da pérola anterior.
    Se alguém tentar trocar uma pérola do meio, todas as posteriores
    ficam com hashes errados — fraude detectada imediatamente!
    """

    def __init__(self):
        self._eventos: List[EventoAuditoria] = []
        self._hash_ultimo = "GENESIS"  # Bloco inicial
        
        # Logger estruturado
        self._logger = logging.getLogger("AUDITORIA_BANCARIA")
        self._logger.setLevel(logging.INFO)
        
        if not self._logger.handlers:
            handler = logging.StreamHandler()
            handler.setFormatter(logging.Formatter(
                '%(asctime)s | %(name)s | %(levelname)s | %(message)s'
            ))
            self._logger.addHandler(handler)

    def registrar(
        self,
        tipo: TipoEvento,
        ip: str,
        endpoint: str,
        resultado: str,
        user_id: Optional[str] = None,
        contexto: Optional[Dict] = None
    ) -> EventoAuditoria:
        """Registra um evento de auditoria imutável."""
        
        evento = EventoAuditoria(
            tipo_evento=tipo,
            user_id=user_id,
            ip_address=ip,
            endpoint=endpoint,
            resultado=resultado,
            dados_contexto=contexto or {},
            hash_anterior=self._hash_ultimo
        )
        
        # Re-calcular hash incluindo hash_anterior
        evento.hash_evento = evento._calcular_hash()
        
        self._eventos.append(evento)
        self._hash_ultimo = evento.hash_evento
        
        # Log estruturado
        nivel = logging.WARNING if resultado == "FAILURE" else logging.INFO
        if resultado == "BLOCKED":
            nivel = logging.ERROR
            
        self._logger.log(nivel, evento.para_json())
        
        return evento

    def verificar_integridade(self) -> Dict[str, Any]:
        """
        Verifica se a cadeia de auditoria foi adulterada.
        
        ANALOGIA: Como verificar se o colar de pérolas está inteiro —
        confere cada pérola e se a conexão com a anterior bate.
        """
        if not self._eventos:
            return {"integro": True, "total_eventos": 0}
        
        hash_anterior = "GENESIS"
        for i, evento in enumerate(self._eventos):
            evento_recalculado = EventoAuditoria(
                tipo_evento=evento.tipo_evento,
                user_id=evento.user_id,
                ip_address=evento.ip_address,
                endpoint=evento.endpoint,
                resultado=evento.resultado,
                dados_contexto=evento.dados_contexto,
                event_id=evento.event_id,
                timestamp=evento.timestamp,
                hash_anterior=hash_anterior
            )
            
            hash_esperado = evento_recalculado._calcular_hash()
            
            if hash_esperado != evento.hash_evento:
                return {
                    "integro": False,
                    "evento_adulterado": i,
                    "event_id": evento.event_id,
                    "esperado": hash_esperado,
                    "encontrado": evento.hash_evento
                }
            
            hash_anterior = evento.hash_evento
        
        return {"integro": True, "total_eventos": len(self._eventos)}


# ═════════════════════════════════════════════════════════════════════════════
# PILAR 7 — DETECÇÃO DE FRAUDES
# ═════════════════════════════════════════════════════════════════════════════
"""
ANALOGIA: Um detetive experiente no banco que observa padrões.
Ele não sabe exatamente quando haverá fraude, mas reconhece sinais:
- João sempre paga PIX de R$50-200. De repente: R$45.000 em 2 minutos?
- Maria sempre acessa de São Paulo. Hoje: Moscou às 3h da manhã?
- Carlos nunca fez TED. Agora 10 TED seguidos para contas novas?

Sistema de pontuação de risco (0-100):
"""

class DetectorFraude:
    """
    Motor de detecção de fraude baseado em regras e análise comportamental.
    
    Em produção, isso seria substituído/complementado por ML (XGBoost, 
    redes neurais) treinado com histórico de transações.
    """

    # Fatores de risco e suas pontuações
    FATORES_RISCO = {
        "HORARIO_INCOMUM":          15,  # 22h-6h
        "GEO_ANOMALIA":             25,  # IP de país diferente
        "VALOR_ANOMALO":            20,  # >5x média histórica
        "FREQUENCIA_ALTA":          20,  # >5 transações em 10 min
        "CONTA_NOVA_DESTINO":       10,  # Conta destino criada <7 dias
        "DISPOSITIVO_NOVO":         15,  # Primeiro acesso neste device
        "MULTIPLAS_TENTATIVAS":     20,  # >3 falhas de autenticação
        "VPN_TOR_DETECTADO":        30,  # IP de VPN/Tor
        "VALOR_REDONDO_SUSPEITO":    5,  # Ex: R$ 5.000 exatos repetidos
    }

    def analisar_transacao(
        self,
        user_id: str,
        valor: float,
        chave_destino: str,
        ip: str,
        hora: int,
        media_historica: float = 500.0,
        pais_atual: str = "BR",
        pais_usual: str = "BR",
        tentativas_auth_falhas: int = 0,
        conta_destino_dias: int = 365,
        dispositivo_novo: bool = False,
        transacoes_ultimos_10min: int = 0,
        usando_vpn: bool = False
    ) -> Dict[str, Any]:
        """
        Calcula score de risco de uma transação (0-100).
        
        ANALOGIA: Cada fator de risco é como uma ficha vermelha.
        Acumulou fichas demais → gerente bloqueia e liga pro cliente.
        """
        
        pontuacao = 0
        fatores_detectados = []
        
        # 1. Horário incomum
        if hora >= 22 or hora < 6:
            pontuacao += self.FATORES_RISCO["HORARIO_INCOMUM"]
            fatores_detectados.append("HORARIO_INCOMUM")
        
        # 2. Anomalia geográfica
        if pais_atual != pais_usual:
            pontuacao += self.FATORES_RISCO["GEO_ANOMALIA"]
            fatores_detectados.append(f"GEO_ANOMALIA:{pais_usual}→{pais_atual}")
        
        # 3. Valor anômalo (>5x média histórica)
        if media_historica > 0 and valor > (media_historica * 5):
            pontuacao += self.FATORES_RISCO["VALOR_ANOMALO"]
            fatores_detectados.append(f"VALOR_ANOMALO:{valor:.2f}x{media_historica:.2f}")
        
        # 4. Frequência alta
        if transacoes_ultimos_10min > 5:
            pontuacao += self.FATORES_RISCO["FREQUENCIA_ALTA"]
            fatores_detectados.append(f"FREQUENCIA_ALTA:{transacoes_ultimos_10min}tx/10min")
        
        # 5. Conta destino nova
        if conta_destino_dias < 7:
            pontuacao += self.FATORES_RISCO["CONTA_NOVA_DESTINO"]
            fatores_detectados.append(f"CONTA_NOVA_DESTINO:{conta_destino_dias}dias")
        
        # 6. Dispositivo novo
        if dispositivo_novo:
            pontuacao += self.FATORES_RISCO["DISPOSITIVO_NOVO"]
            fatores_detectados.append("DISPOSITIVO_NOVO")
        
        # 7. Múltiplas tentativas falhas
        if tentativas_auth_falhas >= 3:
            pontuacao += self.FATORES_RISCO["MULTIPLAS_TENTATIVAS"]
            fatores_detectados.append(f"MULTIPLAS_TENTATIVAS:{tentativas_auth_falhas}")
        
        # 8. VPN/Tor
        if usando_vpn:
            pontuacao += self.FATORES_RISCO["VPN_TOR_DETECTADO"]
            fatores_detectados.append("VPN_DETECTADA")
        
        # 9. Valor redondo suspeito (divisível por 1000)
        if valor >= 1000 and valor % 1000 == 0 and transacoes_ultimos_10min > 2:
            pontuacao += self.FATORES_RISCO["VALOR_REDONDO_SUSPEITO"]
            fatores_detectados.append("VALOR_REDONDO_REPETIDO")
        
        # Cap em 100
        pontuacao = min(pontuacao, 100)
        
        # Determinar ação
        if pontuacao >= 70:
            acao = "BLOQUEAR"
            nivel = "CRITICO"
        elif pontuacao >= 45:
            acao = "REVISAR_MANUAL"
            nivel = "ALTO"
        elif pontuacao >= 25:
            acao = "MFA_ADICIONAL"
            nivel = "MEDIO"
        else:
            acao = "APROVAR"
            nivel = "BAIXO"
        
        return {
            "user_id": user_id,
            "score_risco": pontuacao,
            "nivel_risco": nivel,
            "acao_recomendada": acao,
            "fatores_detectados": fatores_detectados,
            "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
            "valor_analisado": valor,
            "aprovado": acao == "APROVAR"
        }


# ═════════════════════════════════════════════════════════════════════════════
# MODELOS ARQUITETURAIS — Configurações e Padrões
# ═════════════════════════════════════════════════════════════════════════════
"""
PADRÕES ARQUITETURAIS DOCUMENTADOS:

1. API Gateway Pattern:
   Cliente → [API Gateway] → [Auth Service] → [Backend]
   - Gateway centraliza: auth, rate limit, logs, TLS termination
   - Analogia: recepção central do banco → direciona pro andar certo

2. Zero Trust Architecture:
   "Nunca confie, sempre verifique"
   - Mesmo dentro da rede interna, tudo é autenticado
   - Analogia: dentro do banco, cada porta tem crachá específico
   - Não existe "dentro = seguro"

3. Event-Driven Security:
   - Cada evento de segurança dispara workflows automáticos
   - Fraude detectada → bloqueia conta → notifica usuário → alerta compliance
   - Analogia: alarme de incêndio → sprinkler + portas fecham + bombeiros avisados
"""

CONFIGURACAO_SERVICOS = {
    "autenticacao": {
        "url": "/auth",
        "escopos_necessarios": [],
        "rate_limit_por_hora": 10,
        "mfa_obrigatorio": True,
        "descricao": "Login e gerenciamento de sessão"
    },
    "contas": {
        "url": "/v1/accounts",
        "escopos_necessarios": [EscopoBancario.CONTAS_LER],
        "rate_limit_por_hora": 1000,
        "mfa_obrigatorio": False,
        "descricao": "Saldo, extrato, dados da conta"
    },
    "pix": {
        "url": "/v1/payments/pix",
        "escopos_necessarios": [EscopoBancario.PAGAMENTOS_ESC],
        "rate_limit_por_hora": 100,
        "mfa_obrigatorio": True,
        "score_risco_maximo": 44,
        "descricao": "Transferências PIX"
    },
    "ted": {
        "url": "/v1/payments/ted",
        "escopos_necessarios": [EscopoBancario.PAGAMENTOS_ESC],
        "rate_limit_por_hora": 50,
        "mfa_obrigatorio": True,
        "score_risco_maximo": 40,
        "descricao": "Transferências TED"
    },
    "cartoes": {
        "url": "/v1/cards",
        "escopos_necessarios": [EscopoBancario.CARTOES_LER],
        "rate_limit_por_hora": 500,
        "mfa_obrigatorio": False,
        "descricao": "Fatura, limite, bloqueio"
    },
    "credito": {
        "url": "/v1/loans",
        "escopos_necessarios": [EscopoBancario.EMPRESTIMOS_LER],
        "rate_limit_por_hora": 200,
        "mfa_obrigatorio": False,
        "descricao": "Empréstimos e financiamentos"
    },
    "lgpd": {
        "url": "/v1/privacy",
        "escopos_necessarios": [EscopoBancario.CONSENTIMENTOS],
        "rate_limit_por_hora": 50,
        "mfa_obrigatorio": True,
        "descricao": "Consentimentos LGPD e Open Finance"
    }
}


# ═════════════════════════════════════════════════════════════════════════════
# EXEMPLO PRÁTICO: A JORNADA COMPLETA DO "JOÃO MENDES"
# ═════════════════════════════════════════════════════════════════════════════
"""
João Mendes quer fazer um PIX de R$ 2.500 para um amigo.
Acompanhe cada camada de segurança sendo aplicada.
"""

def jornada_joao_mendes():
    """
    Demonstração completa de todos os 7 pilares em ação.
    
    NARRATIVA:
    São 14h. João está em São Paulo, no celular de sempre.
    Quer pagar R$ 2.500 de aluguel via PIX.
    """
    
    print("\n" + "═"*70)
    print("  JORNADA COMPLETA: João Mendes → PIX R$ 2.500")
    print("  Todos os 7 Pilares de Segurança em Ação")
    print("═"*70)
    
    # ── Inicializar sistemas ──────────────────────────────────────────────
    auth       = AutenticacaoMFA()
    jwt_mgr    = GerenciadorJWT(chave_secreta="chave_super_secreta_256bits_producao!")
    rate_lim   = RateLimiter()  # Tentará conectar Redis
    auditor    = AuditorLogger()
    detector   = DetectorFraude()
    
    joao_ip    = "189.28.4.142"  # IP brasileiro real (simulado)
    joao_email = "joao.mendes@email.com"
    joao_cpf   = "52998224725"   # CPF válido para teste

    # ─────────────────────────────────────────────────────────────────────
    # ETAPA 1: AUTENTICAÇÃO — João faz login
    # ─────────────────────────────────────────────────────────────────────
    print("\n📍 ETAPA 1 — Login (Autenticação)")
    print("-" * 40)
    
    # Simular hash da senha de João (como estaria no banco de dados)
    senha_joao = "Senh@Segura123!"
    hash_no_bd = auth.hash_senha(senha_joao)
    print(f"   Hash da senha no BD: {hash_no_bd[:40]}...")
    
    # Simular segredo TOTP de João
    segredo_totp = auth.gerar_segredo_totp()
    uri_qr = auth.gerar_uri_qrcode(segredo_totp, joao_email)
    print(f"   URI QR Code: {uri_qr[:60]}...")
    
    # João digita senha + código TOTP
    codigo_totp_valido = "000000" if not PYOTP_AVAILABLE else pyotp.TOTP(segredo_totp).now()
    
    resultado_auth = auth.fluxo_completo_mfa(
        email=joao_email,
        senha_digitada=senha_joao,
        hash_senha_bd=hash_no_bd,
        segredo_totp=segredo_totp,
        codigo_totp=codigo_totp_valido
    )
    
    print(f"   Fator 1 (senha): {'✅' if resultado_auth['fator1_ok'] else '❌'}")
    print(f"   Fator 2 (TOTP):  {'✅' if resultado_auth['fator2_ok'] else '❌'}")
    print(f"   Autenticado:     {'✅ SIM' if resultado_auth['autenticado'] else '❌ NÃO'}")
    
    if resultado_auth["autenticado"]:
        auditor.registrar(TipoEvento.LOGIN_SUCESSO, joao_ip, "/auth/login", "SUCCESS",
                         user_id=joao_cpf, contexto={"email": joao_email, "mfa": True})
    else:
        auditor.registrar(TipoEvento.LOGIN_FALHA, joao_ip, "/auth/login", "FAILURE",
                         contexto={"motivo": resultado_auth["motivo_falha"]})
        print("   ❌ Autenticação falhou — fluxo encerrado")
        return
    
    # ─────────────────────────────────────────────────────────────────────
    # ETAPA 2: GERAÇÃO DO JWT (Crachá Digital)
    # ─────────────────────────────────────────────────────────────────────
    print("\n📍 ETAPA 2 — Geração do Token JWT")
    print("-" * 40)
    
    escopos = [EscopoBancario.CONTAS_LER, EscopoBancario.PAGAMENTOS_ESC, EscopoBancario.PAGAMENTOS_LER]
    token, payload = jwt_mgr.criar_token(
        user_id=f"usr_{joao_cpf}",
        escopos=escopos,
        cpf=f"***.***.{joao_cpf[-5:-2]}-{joao_cpf[-2:]}",
        duracao_minutos=15
    )
    
    print(f"   Token JWT: {token[:50]}...")
    print(f"   Escopos:   {payload.scope}")
    expira = datetime.datetime.utcfromtimestamp(payload.exp)
    print(f"   Expira em: {expira.strftime('%H:%M:%S')} UTC (15 min)")
    
    # ─────────────────────────────────────────────────────────────────────
    # ETAPA 3: RATE LIMITING — Verificar se João pode fazer requisição
    # ─────────────────────────────────────────────────────────────────────
    print("\n📍 ETAPA 3 — Rate Limiting")
    print("-" * 40)
    
    limite = rate_lim.verificar_limite(joao_ip, "/v1/payments/pix")
    print(f"   Requisições nesta hora: {limite['contador_atual']}/{limite['limite']}")
    print(f"   Permitido:  {'✅ SIM' if limite['permitido'] else '❌ NÃO — bloqueado'}")
    
    if not limite["permitido"]:
        auditor.registrar(TipoEvento.RATE_LIMIT_EXCEDIDO, joao_ip, "/v1/payments/pix", 
                         "BLOCKED", user_id=joao_cpf)
        print("   ❌ Rate limit excedido — tente em", limite["retry_depois"], "segundos")
        return
    
    # ─────────────────────────────────────────────────────────────────────
    # ETAPA 4: AUTORIZAÇÃO — JWT válido + escopos corretos?
    # ─────────────────────────────────────────────────────────────────────
    print("\n📍 ETAPA 4 — Autorização (Verificação do JWT)")
    print("-" * 40)
    
    try:
        claims = jwt_mgr.middleware_autorizacao(
            token=token,
            endpoint="/v1/payments/pix",
            escopos=[EscopoBancario.PAGAMENTOS_ESC]
        )
        print(f"   Usuário autenticado: {claims.get('sub')}")
        print(f"   Nível de confiança:  {claims.get('nivel_confianca', 'LOA2')}")
    except PermissionError as e:
        auditor.registrar(TipoEvento.ACESSO_NEGADO, joao_ip, "/v1/payments/pix",
                         "BLOCKED", user_id=joao_cpf, contexto={"erro": str(e)})
        print(f"   ❌ Acesso negado: {e}")
        return
    
    # ─────────────────────────────────────────────────────────────────────
    # ETAPA 5: VALIDAÇÃO DOS DADOS DO PIX
    # ─────────────────────────────────────────────────────────────────────
    print("\n📍 ETAPA 5 — Validação dos Dados da Transação")
    print("-" * 40)
    
    dados_pix = {
        "chave_pix_destino": "amigo@email.com",
        "valor": 2500.00,
        "descricao": "Aluguel outubro",
        "cpf_pagador": joao_cpf
    }
    
    print(f"   Chave PIX destino: {dados_pix['chave_pix_destino']}")
    
    # Validar chave PIX
    val_pix = validar_chave_pix(dados_pix["chave_pix_destino"])
    print(f"   Validação da chave: {'✅' if val_pix['valido'] else '❌'} ({val_pix.get('tipo', 'inválida')})")
    
    # Validar CPF
    cpf_valido = validar_cpf(dados_pix["cpf_pagador"])
    print(f"   CPF do pagador:    {'✅ válido' if cpf_valido else '❌ inválido'}")
    
    # Pydantic validation (se disponível)
    if PYDANTIC_AVAILABLE:
        try:
            pix = TransacaoPIX(**dados_pix)
            print(f"   Schema Pydantic:   ✅ todos os campos validados")
            print(f"   Idempotency Key:   {pix.idempotency_key[:20]}...")
        except Exception as e:
            print(f"   Schema Pydantic:   ❌ {e}")
            return
    
    # ─────────────────────────────────────────────────────────────────────
    # ETAPA 6: DETECÇÃO DE FRAUDE
    # ─────────────────────────────────────────────────────────────────────
    print("\n📍 ETAPA 6 — Análise de Fraude")
    print("-" * 40)
    
    hora_atual = datetime.datetime.now().hour
    analise = detector.analisar_transacao(
        user_id=joao_cpf,
        valor=dados_pix["valor"],
        chave_destino=dados_pix["chave_pix_destino"],
        ip=joao_ip,
        hora=hora_atual,
        media_historica=500.0,      # João costuma fazer PIX de ~R$500
        pais_atual="BR",
        pais_usual="BR",
        tentativas_auth_falhas=0,
        conta_destino_dias=180,     # Conta do amigo tem 6 meses
        dispositivo_novo=False,
        transacoes_ultimos_10min=1,
        usando_vpn=False
    )
    
    print(f"   Score de risco:    {analise['score_risco']}/100")
    print(f"   Nível:             {analise['nivel_risco']}")
    print(f"   Ação:              {analise['acao_recomendada']}")
    if analise["fatores_detectados"]:
        print(f"   Fatores:           {', '.join(analise['fatores_detectados'])}")
    else:
        print(f"   Fatores:           Nenhum fator suspeito detectado ✅")
    
    if not analise["aprovado"]:
        auditor.registrar(TipoEvento.FRAUDE_DETECTADA, joao_ip, "/v1/payments/pix",
                         "BLOCKED", user_id=joao_cpf, contexto=analise)
        print(f"\n   ❌ Transação bloqueada por risco de fraude!")
        return
    
    # ─────────────────────────────────────────────────────────────────────
    # ETAPA 7: TRANSAÇÃO APROVADA + AUDITORIA FINAL
    # ─────────────────────────────────────────────────────────────────────
    print("\n📍 ETAPA 7 — Transação Aprovada + Registro de Auditoria")
    print("-" * 40)
    
    auditor.registrar(
        tipo=TipoEvento.PIX_APROVADO,
        ip=joao_ip,
        endpoint="/v1/payments/pix",
        resultado="SUCCESS",
        user_id=joao_cpf,
        contexto={
            "valor": dados_pix["valor"],
            "chave_destino": dados_pix["chave_pix_destino"],
            "score_risco": analise["score_risco"],
            "descricao": dados_pix["descricao"],
            "transacao_id": str(uuid.uuid4())
        }
    )
    
    print(f"   ✅ PIX de R$ {dados_pix['valor']:,.2f} APROVADO!")
    print(f"   Destino: {dados_pix['chave_pix_destino']}")
    print(f"   Descrição: {dados_pix['descricao']}")
    
    # Verificar integridade dos logs
    integridade = auditor.verificar_integridade()
    print(f"\n   🔒 Integridade dos logs: {'✅ Íntegra' if integridade['integro'] else '❌ ADULTERADA!'}")
    print(f"   Total de eventos registrados: {integridade['total_eventos']}")
    
    print("\n" + "═"*70)
    print("  ✅ JORNADA COMPLETA — Todos os 7 pilares verificados com sucesso!")
    print("═"*70)


# ═════════════════════════════════════════════════════════════════════════════
# CHECKLIST OWASP TOP 5 + 15 ITENS PRÉ-PRODUÇÃO
# ═════════════════════════════════════════════════════════════════════════════

CHECKLIST_PRE_PRODUCAO = """
╔══════════════════════════════════════════════════════════════════════════════╗
║  CHECKLIST PRÉ-PRODUÇÃO — API BANCÁRIA (15 itens)                          ║
╚══════════════════════════════════════════════════════════════════════════════╝

AUTENTICAÇÃO & AUTORIZAÇÃO
□  1. MFA obrigatório para login e operações de pagamento
□  2. JWT com expiração ≤ 15 min para endpoints de pagamento
□  3. Refresh tokens com rotação (invalidar o anterior ao usar novo)
□  4. PKCE implementado nos fluxos OAuth (evita interceptação do código)
□  5. Escopos granulares — princípio do menor privilégio

TRANSPORTE & INFRAESTRUTURA
□  6. TLS 1.3 mínimo; TLS 1.0 e 1.1 desabilitados
□  7. mTLS em endpoints críticos (PIX, TED, admin)
□  8. Headers de segurança: HSTS, CSP, X-Frame-Options (ver Nginx acima)
□  9. Segredos em cofre (HashiCorp Vault, AWS Secrets Manager) — NUNCA em .env

VALIDAÇÃO & PROTEÇÃO
□  10. Validação server-side em todos os inputs (Pydantic/JOI)
□  11. Rate limiting em todos os endpoints com limites diferenciados
□  12. Parameterized queries (evitar SQL Injection) — nunca f-string no SQL
□  13. Sanitização de output (evitar XSS em respostas JSON que viram HTML)

AUDITORIA & RESPOSTA
□  14. Logs de auditoria imutáveis com retenção ≥ 5 anos (BACEN)
□  15. Plano de resposta a incidentes documentado e testado

──────────────────────────────────────────────────────────────────────────────
OWASP TOP 5 PARA APIs FINANCEIRAS
──────────────────────────────────────────────────────────────────────────────

1. BROKEN OBJECT LEVEL AUTHORIZATION (BOLA)
   Problema: GET /accounts/{id} sem verificar se o ID pertence ao usuário logado
   Solução:  Sempre filtrar por user_id do JWT, nunca confiar no ID da URL
   
2. BROKEN AUTHENTICATION
   Problema: Senhas fracas, sem MFA, tokens sem expiração
   Solução:  bcrypt rounds=12, TOTP obrigatório, JWT com exp curto
   
3. EXCESSIVE DATA EXPOSURE
   Problema: Retornar objeto completo quando precisava de 2 campos
   Solução:  Projeções explícitas, nunca retornar campos sensíveis (senha, CVV)
   
4. LACK OF RESOURCES & RATE LIMITING
   Problema: Endpoint sem limite → ataque de força bruta ou DDoS
   Solução:  Rate limiting por IP + user_id, com sliding window
   
5. INJECTION (SQL, NoSQL, Command)
   Problema: f"SELECT * FROM users WHERE cpf='{cpf}'" → SQL Injection
   Solução:  db.query("SELECT * FROM users WHERE cpf=?", [cpf])
"""

# ═════════════════════════════════════════════════════════════════════════════
# GLOSSÁRIO TÉCNICO (22 termos)
# ═════════════════════════════════════════════════════════════════════════════

GLOSSARIO = {
    "OAuth 2.0": "Protocolo de delegação de autorização. Permite que João autorize o app X a acessar suas contas no banco Y, sem dar a senha. Como dar uma chave cópia da porta de serviço, não a chave mestra.",
    "JWT": "JSON Web Token. Crachá digital assinado criptograficamente. Contém identidade e permissões. Não precisa de consulta ao banco a cada requisição.",
    "FAPI": "Financial-grade API. Extensão do OAuth 2.0 mais rigorosa para serviços financeiros. Obriga PKCE, mTLS, tokens de vida curta e outros controles.",
    "mTLS": "Mutual TLS. Ambos cliente e servidor apresentam certificados X.509. Garante identidade nas duas pontas — não só do servidor.",
    "PKCE": "Proof Key for Code Exchange. Proteção adicional no OAuth para apps móveis e SPAs. Evita que um app malicioso intercepte o código de autorização.",
    "LGPD": "Lei Geral de Proteção de Dados (Lei 13.709/2018). Equivalente brasileiro ao GDPR europeu. Bancos devem ter consentimento explícito e permitir portabilidade/exclusão.",
    "TOTP": "Time-based One-Time Password. Código de 6 dígitos que muda a cada 30 segundos. Algoritmo HMAC com o horário atual como input.",
    "bcrypt": "Função de hash especialmente projetada para senhas. Lenta propositalmente (fator de custo ajustável). Inclui salt automático.",
    "Sliding Window": "Algoritmo de rate limiting que considera sempre a última N horas/minutos reais, evitando bursts que Fixed Window permite.",
    "Rate Limiting": "Controle de quantas requisições um cliente pode fazer por período. Protege contra brute force, DDoS e scraping.",
    "Open Banking": "Sistema regulado pelo BACEN que permite compartilhamento de dados e serviços financeiros entre instituições, com consentimento do cliente.",
    "PIX": "Sistema de pagamentos instantâneos do Banco Central do Brasil. Disponível 24/7. Liquidação em até 10 segundos.",
    "BACEN": "Banco Central do Brasil. Regulador do sistema financeiro nacional. Define regras para Open Banking, PIX, segurança de APIs.",
    "LOA": "Level of Assurance. Nível de confiança da autenticação. LOA1=senha simples, LOA2=MFA, LOA3=biometria+hardware token.",
    "Zero Trust": "Modelo onde nenhuma rede, usuário ou serviço é confiado por padrão. Tudo é autenticado e autorizado, mesmo dentro da rede interna.",
    "API Gateway": "Ponto de entrada único para todas as APIs. Centraliza auth, rate limit, logging, TLS termination e roteamento.",
    "OWASP": "Open Web Application Security Project. Organização que publica o Top 10 de vulnerabilidades mais críticas em aplicações.",
    "Forward Secrecy": "Propriedade do TLS onde comprometer a chave privada do servidor hoje não decripta tráfego passado. Chaves de sessão são efêmeras.",
    "HSTS": "HTTP Strict Transport Security. Header que instrui o browser a usar HTTPS por pelo menos 1 ano — mesmo se o usuário digitar HTTP.",
    "OCSP Stapling": "Mecanismo para verificar se um certificado TLS foi revogado, sem depender do cliente consultar a CA. Mais rápido e privado.",
    "Idempotency Key": "UUID enviado pelo cliente em cada requisição de pagamento. Permite ao servidor reconhecer e ignorar retentativas duplicadas com segurança.",
    "EVP": "Endereço Virtual de Pagamento. Chave PIX aleatória no formato UUID, sem revelar dados pessoais do titular.",
}


# ═════════════════════════════════════════════════════════════════════════════
# PONTO DE ENTRADA
# ═════════════════════════════════════════════════════════════════════════════

def mostrar_glossario():
    print("\n" + "═"*70)
    print("  GLOSSÁRIO — 22 Termos Técnicos de Segurança Bancária")
    print("═"*70)
    for termo, definicao in GLOSSARIO.items():
        print(f"\n  📖 {termo}")
        print(f"     {definicao}")


def mostrar_checklist():
    print(CHECKLIST_PRE_PRODUCAO)


def mostrar_nginx():
    print("\n" + "═"*70)
    print("  CONFIGURAÇÃO NGINX — TLS 1.3 + mTLS + Security Headers")
    print("═"*70)
    print(NGINX_CONFIG_SEGURO)


def menu_principal():
    print("\n" + "╔" + "═"*68 + "╗")
    print("║" + "  SEGURANÇA EM API BANCÁRIA — 7 PILARES".center(68) + "║")
    print("║" + "  Sistema Completo de Demonstração".center(68) + "║")
    print("╚" + "═"*68 + "╝")
    print("""
  Escolha uma demonstração:
  
  [1] Jornada Completa do João Mendes (PIX + todos os pilares)
  [2] Testar Autenticação MFA isolada
  [3] Testar Rate Limiting
  [4] Testar Detecção de Fraude
  [5] Testar Validação PIX e CPF
  [6] Mostrar Checklist OWASP
  [7] Mostrar Glossário (22 termos)
  [8] Mostrar Config Nginx
  [0] Executar TUDO (demo completa)
    """)


if __name__ == "__main__":
    import sys
    
    # Se argumento passado, executa direto
    if len(sys.argv) > 1:
        opcao = sys.argv[1]
    else:
        menu_principal()
        opcao = input("  Opção: ").strip()
    
    if opcao == "1" or opcao == "0":
        jornada_joao_mendes()
    
    if opcao == "2":
        print("\n🔐 DEMO MFA")
        auth = AutenticacaoMFA()
        segredo = auth.gerar_segredo_totp()
        hash_s  = auth.hash_senha("MinhaSenha@123")
        codigo  = "000000" if not PYOTP_AVAILABLE else pyotp.TOTP(segredo).now()
        r = auth.fluxo_completo_mfa("user@teste.com", "MinhaSenha@123", hash_s, segredo, codigo)
        print(json.dumps(r, indent=2, ensure_ascii=False))
    
    if opcao == "3":
        print("\n⏱ DEMO RATE LIMITING")
        rl = RateLimiter()
        for i in range(5):
            r = rl.verificar_limite("192.168.1.1", "/auth/login")
            status = "✅ PERMITIDO" if r["permitido"] else "❌ BLOQUEADO"
            print(f"  Req #{i+1}: {status} | {r['contador_atual']}/{r['limite']}")
    
    if opcao == "4":
        print("\n🚨 DEMO DETECÇÃO DE FRAUDE")
        d = DetectorFraude()
        # Cenário suspeito: noite, VPN, valor alto, conta nova
        r = d.analisar_transacao(
            user_id="12345678900", valor=45000, chave_destino="fraude@pix.com",
            ip="185.220.101.1", hora=3, media_historica=200,
            pais_atual="RU", pais_usual="BR", usando_vpn=True,
            conta_destino_dias=2, transacoes_ultimos_10min=8
        )
        print(json.dumps(r, indent=2, ensure_ascii=False))
    
    if opcao == "5":
        print("\n✅ DEMO VALIDAÇÃO")
        testes_cpf = ["529.982.247-25", "111.111.111-11", "000.000.000-00", "123.456.789-09"]
        for cpf in testes_cpf:
            print(f"  CPF {cpf}: {'✅' if validar_cpf(cpf) else '❌'}")
        
        testes_pix = ["joao@email.com", "+5511999999999", "529.982.247-25",
                      "7e9e86b8-c5d8-4f0e-af21-ae3f9e5a5a1f", "INVALIDA"]
        for pix in testes_pix:
            r = validar_chave_pix(pix)
            print(f"  PIX '{pix}': {'✅ ' + r['tipo'] if r['valido'] else '❌ inválida'}")
    
    if opcao == "6":
        mostrar_checklist()
    
    if opcao == "7":
        mostrar_glossario()
    
    if opcao == "8":
        mostrar_nginx()
    
    if opcao == "0":
        # Demo completa
        mostrar_checklist()
        mostrar_glossario()
