# Relatório técnico de análise de segurança

Data: 2026-12-07

## Resumo executivo

A análise identificou cinco falhas concretas no artefato laboratorial `vuln.py`: SQL injection com bypass de autenticação, exposição da senha em saída de depuração, credencial padrão conhecida, armazenamento de senha em texto puro e divulgação de erros SQLite. O bypass de autenticação e a impressão da senha foram reproduzidos localmente, usando apenas o banco SQLite em memória do próprio laboratório. Nenhum sistema externo foi acessado.

Como solicitado, `vuln.py` foi preservado. Foi criada uma implementação separada (`vuln_fixed.py`) e uma suíte de doze testes (`test_vuln_fixed.py`). A limitação funcional identificada após a revisão inicial foi corrigida: `main()` agora provisiona uma conta temporária com credenciais digitadas pelo usuário e permite testar um login bem-sucedido, sem credencial fixa. Os doze testes e a compilação passaram.

## 1. Contexto

- Aplicação analisada: repositório de instruções e documentação do DIO Agent, incluindo o artefato educacional `vuln.py`.
- Objetivo: revisão AppSec do conteúdo disponível, comprovação local controlada das falhas e entrega de correção separada com testes.
- Ambiente: análise local em Windows, Python e SQLite em memória. Não há serviço de rede iniciado por `vuln.py`.
- O projeto não apresenta manifesto de dependências para uma aplicação executável; o código analisado usa módulos da biblioteca padrão.

## 2. Escopo

Incluído:

- Revisão dos arquivos de instrução, persona, conhecimento, skills, documentação e configuração presentes no repositório.
- Análise estática e execução local de `vuln.py` e da implementação corrigida.
- Verificação de entradas de autenticação, saída de depuração, armazenamento de credenciais e tratamento de erros.

Fora do escopo:

- Sistemas externos, o serviço You.com/MCP citado em `docs/youcom-mcp.md`, a plataforma DIO, ferramentas de terceiros e qualquer alvo de rede.
- Avaliação de um serviço implantado, pois não há serviço de aplicação ou endpoint HTTP neste projeto.
- Auditoria de dependências via banco externo; não foi encontrado manifesto de dependências da aplicação.

O arquivo `vuln.py` foi lido e não foi editado. Também foram preservadas as alterações e os arquivos preexistentes no diretório de trabalho; nenhum commit foi feito.

## 3. Vulnerabilidades

### F-01 — SQL injection permite contornar a autenticação

- Arquivo: `vuln.py:25-36`.
- CWE: CWE-89 — Improper Neutralization of Special Elements used in an SQL Command.
- Severidade: **Alta** para qualquer reutilização em autenticação acessível a usuários; a exposição do artefato atual é limitada por ser um programa local, sem rede e com banco efêmero.
- Probabilidade: Alta se a função receber entradas não confiáveis em uma aplicação; as duas entradas são concatenadas diretamente na consulta, sem validação ou parametrização.

**Evidências:** `vuln.py:27-30` incorpora `username` e `password` por interpolação na string SQL; `vuln.py:35` executa essa consulta. Em teste local contra o SQLite em memória, uma entrada de usuário construída para alterar a condição retornou um registro: `auth_bypass=True`. A mesma execução verificou separadamente que a senha enviada aparecia na saída: `password_in_debug_output=True`.

**Causa e impacto:** dados controlados pelo usuário passam a ser interpretados como sintaxe SQL. No código atual, a consulta decide se o login é aceito; o bypass afeta a integridade da decisão de autenticação e poderia expor dados ou funcionalidades protegidas se essa função fosse integrada a um serviço real. O código atual só faz um `SELECT` e não oferece, por si só, acesso remoto.

### F-02 — Senha fornecida é impressa na saída de depuração

- Arquivo: `vuln.py:27-35`.
- CWE: CWE-532 — Insertion of Sensitive Information into Log File (a saída padrão pode ser capturada por logs do terminal ou do harness).
- Severidade: **Média**.
- Probabilidade: Média: a consulta é impressa em toda tentativa, e contém a senha digitada; a exposição a terceiros depende de captura, retenção ou compartilhamento da saída.

**Evidências:** `vuln.py:32-33` imprime a consulta completa; essa consulta inclui a senha devido à interpolação em `vuln.py:29`. O teste local de reprodução confirmou que o valor de senha fornecido estava no texto capturado da saída.

**Impacto:** perda de confidencialidade da senha e possível reutilização da credencial caso a mesma senha seja usada em outro serviço. Não foi identificado um coletor de logs configurado neste repositório.

### F-03 — Credencial administrativa conhecida e embutida no código

- Arquivo: `vuln.py:17-20`.
- CWE: CWE-798 — Use of Hard-coded Credentials (também relacionado a CWE-259 — Use of Hard-coded Password).
- Severidade: **Média** no laboratório; **Alta** se o padrão for reutilizado em uma implantação real.
- Probabilidade: Alta para quem executa o programa: o usuário e a senha estão visíveis no código e são inseridos automaticamente.

**Evidências:** `vuln.py:17-20` cria um registro `admin` com senha fixa `admin123`. O banco é em memória, o que limita a persistência, mas não torna o segredo desconhecido nem apropriado para autenticação real.

**Impacto:** um usuário que conheça a credencial pode se autenticar sem autorização legítima, afetando a integridade do controle de acesso e, dependendo das funções associadas, a confidencialidade de dados.

### F-04 — Senha armazenada em texto puro

- Arquivo: `vuln.py:9-14` e `vuln.py:17-20`.
- CWE: CWE-256 — Plaintext Storage of a Password.
- Severidade: **Média** no artefato isolado; **Alta** se a prática for levada para um banco persistente ou serviço real.
- Probabilidade: Média no contexto atual: o valor é inserido diretamente em uma coluna chamada `password`; o banco é temporário, mas o processo mantém o dado em claro.

**Evidências:** o esquema declara `password TEXT` e o `INSERT` armazena diretamente a string fixa. Não há salt ou função de derivação de senha.

**Impacto:** leitura do banco ou de um dump de memória revelaria a senha sem quebra criptográfica; a exposição também pode comprometer outros serviços se houver reutilização da senha.

### F-05 — Detalhes internos de erro SQLite são retornados ao usuário

- Arquivo: `vuln.py:56-57`.
- CWE: CWE-209 — Generation of Error Message Containing Sensitive Information.
- Severidade: **Baixa** no programa local atual.
- Probabilidade: Média: entradas malformadas podem produzir uma exceção SQLite, e o código inclui a mensagem original na resposta.

**Evidências:** o bloco `except sqlite3.Error as error` imprime `error` sem sanitização. A consequência observada depende da exceção e do ambiente; não foi feita uma enumeração de mensagens além da inspeção do fluxo de tratamento.

**Impacto:** mensagens podem revelar sintaxe, nomes ou detalhes de implementação. Não há evidência de que o banco ou qualquer serviço esteja acessível remotamente neste projeto.

## 4. Referências

- CWE-89, CWE-532, CWE-798, CWE-259, CWE-256 e CWE-209, conforme listados em cada achado.
- OWASP Top 10 2021: A03 — Injection, aplicável ao achado F-01.
- Não foi atribuído mapeamento MITRE ATT&CK: o escopo é um laboratório local e não há comportamento de ameaça observado que justifique esse vínculo.

## 5. Impacto consolidado

- **Confidencialidade:** exposta pela senha em texto puro e impressa na saída; uma falha de autenticação integrada a outras funções poderia permitir acesso a dados protegidos.
- **Integridade:** comprometida pela possibilidade de contornar a decisão de login.
- **Disponibilidade:** não foi demonstrado impacto direto no código atual; a consulta é de leitura e o banco existe apenas durante o processo.

## 6. Probabilidade consolidada

As falhas de SQL injection e de credencial padrão são diretamente alcançáveis no programa local ao fornecer entradas ou usar os valores codificados. A falha de logging ocorre em toda chamada de `login`. A exploração por um terceiro remoto não foi demonstrada e não é suportada pela arquitetura atual observada, que não inicia serviço de rede. Classificações de maior risco em implantação são condicionais à reutilização do código em uma aplicação com usuários ou dados reais.

## 7. Severidade consolidada

| ID | Achado | Severidade | Observação de contexto |
|---|---|---|---|
| F-01 | SQL injection / bypass de autenticação | Alta | Alta se integrado a autenticação real; sem exposição remota demonstrada aqui. |
| F-02 | Senha em saída de depuração | Média | Depende de captura ou retenção da saída. |
| F-03 | Credencial padrão hardcoded | Média | Alta se reutilizada em implantação real. |
| F-04 | Senha em texto puro | Média | Alta com persistência ou dados reais. |
| F-05 | Mensagem SQLite exposta | Baixa | Detalhes limitados no programa local. |

## 8. Correção recomendada e implementação

Foi criada `vuln_fixed.py`; o artefato intencionalmente vulnerável permaneceu intacto.

- `vuln_fixed.py:59-62` consulta por nome de usuário com placeholder SQL e valor separado, impedindo que a entrada seja interpretada como sintaxe.
- `vuln_fixed.py:19-25` deriva a senha com PBKDF2-HMAC-SHA256; `vuln_fixed.py:49-54` usa salt aleatório e persiste apenas salt e hash.
- `vuln_fixed.py:15-16` define parâmetros demonstrativos do hash; aplicações reais devem calibrá-los para o hardware e política atuais e considerar uma biblioteca aprovada de hash de senha.
- `vuln_fixed.py:28-41` não insere usuário padrão.
- `vuln_fixed.py:85-86` e `vuln_fixed.py:96` leem as senhas sem eco no terminal. Nenhuma consulta ou senha é impressa.
- `vuln_fixed.py:104-106` substitui detalhes de SQLite por mensagem genérica.
- `vuln_fixed.py:64-66` também executa o hash para usuário inexistente, reduzindo diferenças de tempo óbvias na enumeração de contas; isso não garante tempo de resposta perfeitamente constante.

A versão corrigida continua usando um banco em memória. A limitação identificada na revisão anterior era que `main()` tentava autenticar em um banco vazio, sem caminho interativo para criar conta. Agora `main()` solicita usuário, senha e confirmação, cria uma conta temporária usando o hash e o salt já implementados e, em seguida, solicita as credenciais para login. Não há conta nem senha padrão no código. O cadastro é apenas para demonstração local: a conta existe somente durante aquela execução e não representa provisionamento confiável para produção.

## 9. Validação

Executado localmente:

- Reprodução controlada do artefato original: confirmou bypass de autenticação (`auth_bypass=True`) em SQLite em memória e presença da senha de teste na saída (`password_in_debug_output=True`).
- `python -B -m unittest -v test_vuln_fixed`: **12 testes executados, 12 aprovados**. Os fluxos interativos simulados cobrem cadastro temporário seguido de login bem-sucedido, senha incorreta e confirmação divergente, sem expor senhas na saída.
- `test_vuln_fixed.py:96-116` comprova especificamente que a divergência exibe a rejeição, não inclui nenhuma das senhas na saída, não chama `create_user()` e fecha a conexão (uma operação posterior nela gera `sqlite3.ProgrammingError`).
- A compilação `PYTHONPYCACHEPREFIX='D:/Dados/Hermes/cache/scratch/dio-agent-pycache' python -m py_compile vuln_fixed.py test_vuln_fixed.py` concluiu com código 0; os bytecodes foram direcionados ao diretório de scratch do Hermes, fora do repositório.
- Os demais testes cobrem usuário ausente, ausência de contas padrão, rejeição de entrada SQL maliciosa, username legítimo com aspas, hash/salt em vez de senha em claro, rejeição de credenciais vazias e ocultação de detalhes internos de erros.
- `git diff --check` retornou código 2 por espaços em branco no fim dos arquivos preexistentes modificados `AGENTS.md`, `README.md` e `agent/persona.md`. Esses arquivos já estavam alterados antes da análise e não foram corrigidos para evitar tocar em mudanças do usuário.

Não foram realizados testes de rede, testes em serviços externos, fuzzing amplo, análise dinâmica de uma aplicação implantada ou varredura de dependências remotas.

## 10. Risco residual e limitações

- `vuln.py` continua vulnerável por solicitação expressa e deve permanecer identificado como exemplo de laboratório, nunca como implementação para produção.
- `vuln_fixed.py` é uma demonstração local, não um sistema completo: SQLite em memória, conta criada por quem executa a demonstração, sem provisionamento confiável ou persistência, limitação de tentativas, MFA, política de senha ou autorização de recursos. Não use o cadastro aberto deste fluxo como controle de acesso de produção.
- A mitigação temporal para usuários inexistentes reduz uma diferença óbvia, mas não equivale a uma garantia de tempo constante do fluxo completo.
- A documentação `docs/youcom-mcp.md` orienta conectar um endpoint remoto MCP. Consultas encaminhadas a esse serviço podem envolver dados externos ao projeto; o endpoint e a política de tratamento não foram avaliados, pois o escopo proíbe acesso externo. Evite enviar segredos ou dados pessoais em buscas.
- A análise de segurança de instruções de agente não comprova isolamento das ferramentas de cada harness. Permissões e confirmação de ações dependem do harness usado e não podem ser inferidas apenas pelos arquivos deste repositório.
