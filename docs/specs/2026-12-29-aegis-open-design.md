# Design Document — `aegis-open` (Plataforma Modular de Ciberdefesa *On-Prem* com IA Responsável)

**Data:** 2026-12-29  
**Autor / Arquiteto:** João Cunha & SOC Architect Partner  
**Estado:** Aprovado pelo autor (com foco "Lynis para Windows & Linux" no Módulo 1) — pronto para planeamento faseado.  
**Licença prevista:** MIT (Open-Source)

---

## 1. Propósito e Visão ("O Porquê")

Pequenas e médias organizações, municípios e equipas técnicas enfrentam hoje um desequilíbrio estrutural:
- Atacantes já utilizam IA para escalar reconhecimento, *phishing* dirigido, exploração de *misconfigurations* e evasão.
- Soluções comerciais equivalentes (ex.: NDR enterprise, DLP avançado, XDR) custam dezenas de milhares de euros por ano e empurram frequentemente telemetria sensível para clouds de terceiros.
- Software instalado em produção traz frequentemente vulnerabilidades conhecidas e **definições por defeito inseguras** (*insecure-by-default*).

O **`aegis-open`** *(nome provisório — alterável)* propõe uma **plataforma modular *on-prem*, gratuita, ultraleve e auditável** que:
1. **Orquestra e valoriza motores open-source maduros** (Wazuh, Suricata, Sysmon, YARA, bases OSV/CVE) em vez de reinventar um antivírus de kernel do zero.
2. **Protege dados confidenciais por desenho** (privacidade *zero-leak* inspirada no `soc-shield`) antes de qualquer análise assistida por IA (cloud anonimizada ou LLM local).
3. **Corre em hardware modesto** (ex.: i5 / 16 GB RAM, `< 256 MB` RAM no núcleo) e funciona tanto em **produção contínua** como em **modo *offline replay*** (0 VMs ligadas para desenvolvimento e testes).

---

## 2. Objetivos, *Non-Goals* e *Anti-Goals*

### Objetivos (v1.0)
- **Módulo 1 — Auditor *Secure-by-Default*:** detetar definições inseguras por defeito (Windows e Linux), inventariar software/pacotes instalados, cruzar CVEs (com controlo explícito de rede *opt-in* ou base offline), calcular *Posture Score* (0–100) e gerar recomendações de *hardening* mapeadas a **CIS / ISO 27001 / NIS2**.
- **Módulo 2 — Correlacionador & NDR Comportamental Leve:** ingerir logs de **Suricata (`eve.json`)**, **Wazuh (`alerts.json`)** e **Endpoint USB DLP (`dlp_events.json`)**, aprender *baselines* comportamentais em **SQLite** (destinos habituais, volume por hora, *beaconing* periódico, portas raras) e detetar desvios sem depender apenas de assinaturas rígidas.
- **Camada de Privacidade & Auditoria:** pseudonimização determinística + redação irreversível de segredos + cadeia de auditoria `SHA-256` antes de qualquer exportação ou consulta a IA.
- **Pronto para Produção:** empacotável em Python/Docker/`systemd`, com controlo *human-in-the-loop* para qualquer ação de resposta, e validado desde o dia 1 com `unittest`, `bandit`, `pip-audit`, `ruff` e GitHub Actions CI.

### *Non-Goals* (O que NÃO vamos construir)
- Não vamos escrever um driver antivírus de kernel (EDR/AV) nem um motor de inspeção de pacotes (DPI) do zero — integramos com **Suricata**, **Wazuh**, **Sysmon** e **YARA**.
- Não vamos exigir Elasticsearch, Kafka ou GPUs dedicadas para o núcleo da plataforma.
- Não vamos reivindicar certificação automática de conformidade RGPD, NIS2 ou ISO 27001 (o software apoia e gera evidências; a conformidade depende de governação humana).

### *Anti-Goals* (O que seria um fracasso mesmo funcionando tecnicamente)
- **Exfiltração acidental:** enviar logs brutos, IPs reais, NIFs ou credenciais para qualquer API cloud.
- **Ações destrutivas autónomas:** bloquear utilizadores, alterar firewall ou aplicar *hardening* em produção sem revisão e confirmação humana (*dry-run* por omissão).
- **Fadiga de alertas (*alert fatigue*):** gerar centenas de falsos positivos por dia sem pontuação de risco nem agrupamento.
- **Dependência cega de IA:** o sistema tem de continuar 100% funcional, determinístico e útil **mesmo sem internet e sem LLM** (*graceful degradation*).

---

## 3. Restrições e Requisitos de Produção

- **Hardware alvo mínimo:** CPU modesta (ex.: Intel i5), `< 256 MB` RAM no núcleo `aegis-open` (coexistindo confortavelmente num PC de 16 GB RAM ou numa VM Linux de 2 GB em produção).
- **Linguagem & Dependências:** Python 3.11+ com dependências mínimas (stdlib + `cryptography` + `Flask`), mantendo a superfície de ataque da cadeia de fornecimento reduzida.
- **Armazenamento local:** SQLite (com modo WAL e permissões POSIX `0o700`/`0o600`) para histórico de auditorias, *baselines* comportamentais e casos.
- **Segurança aplicacional (OWASP ASVS):** bind em `127.0.0.1` por omissão, CSP estrito sem `'unsafe-inline'`, proteção CSRF/Origin, sem segredos em código, e *reverse proxy* externo (TLS + SSO/MFA) obrigatório para uso multi-utilizador.
- **Dois modos de execução:**
  - **`offline` / `replay`:** lê snapshots/ficheiros (`eve.json`, `alerts.json`, `dlp_events.json`, snapshot de host) sem precisar de rede nem VMs ligadas.
  - **`production` / `daemon`:** recolha periódica (*systemd timer* / *cron* / *tail* incremental com bookmark) e painel local endurecido.

---

## 4. Abordagens Consideradas

| Abordagem | Descrição | Trade-off | Decisão |
|---|---|---|---|
| **A — Plataforma Modular *On-Prem* Ultraleve** | Núcleo único leve (SQLite + Privacy Gateway + Painel) que integra Módulo 1 (Auditor *Secure-by-Default*) e Módulo 2 (NDR/Correlacionador leve) + conectores para projetos existentes. | Exige disciplina modular limpa desde o início. | **Escolhida** — alinha com a visão integrada para produção e cabe nos 16 GB RAM. |
| **B — Apenas Auditor *Secure-by-Default*** | Ferramenta isolada de auditoria de software e *misconfigurations*. | Não cobre deteção de rede/comportamental nem integra Suricata/Wazuh. | Incorporada como **Módulo 1** da Abordagem A. |
| **C — Apenas Open-NDR Comportamental** | Motor puro de anomalias de rede sobre Zeek/Suricata. | Difícil de usar por quem não tem SPAN/TAP ou Suricata configurado. | Incorporada como **Módulo 2** da Abordagem A. |

---

## 5. Arquitetura de Referência (`aegis-open`)

```mermaid
flowchart LR
    subgraph Sources["Fontes Locais / On-Prem"]
        H["Host Windows/Linux<br/>(Software & Configs)"]
        S["Suricata eve.json"]
        W["Wazuh alerts.json"]
        D["Endpoint USB DLP<br/>dlp_events.json"]
    end

    subgraph Core["aegis-open Core (<256 MB RAM, 100% Local)"]
        M1["Módulo 1: Auditor<br/>Secure-by-Default<br/>(CIS / CVEs / Hardening)"]
        M2["Módulo 2: NDR Leve &<br/>Correlacionador<br/>(Baselines SQLite)"]
        DB[("SQLite Local<br/>Baselines, Achados,<br/>Casos")]
        PG["Privacy Gateway<br/>(Pseudonimização +<br/>Redação + SHA-256 Audit)"]
        UI["CLI + Web UI Local<br/>(127.0.0.1 / Human-in-the-Loop)"]
    end

    subgraph OptionalAI["IA Opcional (Zero Dados Brutos)"]
        LLM_L["LLM Local<br/>(Ollama / On-Prem)"]
        LLM_C["LLM Cloud<br/>(Apenas Payload Anonimizado)"]
    end

    subgraph Response["Saídas Acionáveis (Aprovação Humana)"]
        FG["Lista IoCs -> fortigate-ioc-portal"]
        HR["Plano de Hardening (dry-run)"]
        WZ["Regras Wazuh XML / Sigma"]
    end

    H --> M1 --> DB
    S --> M2
    W --> M2
    D --> M2
    M2 --> DB
    DB --> UI
    DB --> PG
    PG --> LLM_L
    PG --> LLM_C
    UI --> FG
    UI --> HR
    UI --> WZ
```

### Detalhe dos 2 Módulos Iniciais

#### Módulo 1 — Auditor *Secure-by-Default* — "Lynis para Windows & Linux" (`aegis audit`)
Inspirado na simplicidade e rigor do **Lynis** (hoje inexistente de forma equivalente, leve e open-source em Windows), executa auditorias locais *read-only* rápidas e gera um **Hardening Index (0–100)** separado em **Warnings** (risco imediato) e **Suggestions** (melhorias recomendadas):
1. **Verificações de Configuração Insegura por Defeito (Read-Only):**
   - **Windows:** Windows Defender (Real-Time Protection), Windows Firewall (Domain/Private/Public), SMBv1 ativo, RDP exposto sem NLA, UAC desativado, políticas de execução PowerShell, BitLocker/encriptação de disco, serviços críticos sem *hardening*, permissões de contas administrativas locais.
   - **Linux:** `sshd_config` (`PermitRootLogin`, `PasswordAuthentication`), firewall (`ufw`/`nftables`), permissões inseguras em ficheiros críticos (`/etc/shadow`, chaves SSH), portas à escuta em `0.0.0.0`.
2. **Inventário de Software & CVEs:**
   - Recolhe lista de pacotes/aplicações (ou aceita snapshot JSON para auditar máquinas remotas offline).
   - **100% offline por omissão** (base local de regras/CVEs críticas); flag opcional **`--online-osv`** envia apenas `nome_do_pacote + versão` à API pública OSV.dev (nunca hostnames, utilizadores ou IPs!).
3. **Saída:**
   - **Hardening Index (0–100)** + relatório estruturado (Terminal, JSON e Markdown) com **Warnings** e **Suggestions** mapeados a **CIS Controls / ISO 27001:2022 / NIS2**.
   - **Comandos de remediação em modo *dry-run*** (mostra exatamente o que mudaria; nunca aplica automaticamente).

#### Módulo 2 — Correlacionador & NDR Comportamental Leve (`aegis detect`)
1. **Ingestores Unificados (Normalização para Esquema Interno Comum):**
   - **Suricata `eve.json`** (alertas, `flow`, `dns`, `tls`, `http`).
   - **Wazuh `alerts.json`** (incluindo Sysmon Event IDs 1, 10, 11 e AD).
   - **Endpoint USB DLP `dlp_events.json`**.
2. **Motor Comportamental Determinístico (Alternativa Leve a NDR Comercial):**
   - **Novos destinos raros:** host interno a contactar domínio/IP externo nunca visto durante a janela de *baseline*.
   - **Deteção de *Beaconing* C2:** analisa intervalos regulares entre ligações repetidas para o mesmo destino (baixo desvio-padrão de intervalos + contagem mínima).
   - **Pico anómalo de exfiltração (volume/ratio):** aumento súbito de `bytes_toserver` face à média histórica do host (ex.: > 3× desvio padrão).
   - **Correlação Multi-Sinal (Baixo Ruído):** eleva automaticamente a criticidade quando o mesmo host/utilizador dispara **2+ sinais distintos** numa janela curta (ex.: alerta DLP USB + pico de tráfego externo + processo PowerShell suspeito).
3. **Saída:**
   - Incidentes agrupados com explicação clara em linguagem humana (*"Porquê este alerta disparou"*), pontuação `0–100`, IoCs normalizados prontos para `fortigate-ioc-portal`, e botão/comando para exportar versão anonimizada via **Privacy Gateway**.

---

## 6. Fases de Entrega (Incremental e Verificável)

- **Fase 1 — Fundação + Módulo 1 (Auditor *Secure-by-Default*):** estrutura do pacote, SQLite local com permissões `0o700`/`0o600`, auditor read-only Windows/Linux + snapshot offline, *Posture Score*, mapeamento ISO 27001/NIS2, testes unitários e CI verde.
- **Fase 2 — Módulo 2 (NDR Comportamental Leve + Correlacionador):** ingestores `eve.json` (Suricata), `alerts.json` (Wazuh) e `dlp_events.json`, *baselines* em SQLite, deteção de *beaconing* + exfiltração + novos destinos + correlação multi-sinal, testes com fixtures reais/sintéticas.
- **Fase 3 — Privacy Gateway + Painel Web Local + Conectores:** integração da camada de pseudonimização/auditoria `SHA-256`, interface Flask endurecida em `127.0.0.1`, exportação de IoCs para `fortigate-ioc-portal` e suporte opcional a LLM local (Ollama) ou cloud anonimizada.
- **Fase 4 — Empacotamento de Produção:** `Dockerfile` non-root (`read_only: true`), `docker-compose.yml`, units `systemd`, `SECURITY.md`, `bandit` + `pip-audit` + `ruff` no CI.

---

## 7. Decisões do Autor (Para Confirmar na Aprovação)

1. **Nome do projeto:** gostas de **`aegis-open`** ou preferes outro nome (ex.: `shield-stack`, `open-cyber-guard`, etc.)?
2. **Consulta de CVEs no Módulo 1:** preferes que o cruzamento de vulnerabilidades seja **100% offline por omissão** (com flag `--online-osv` opcional que envia apenas `pacote + versão` para a API pública OSV.dev), ou queres começar já apenas com regras de configuração insegura + base CVE local?
