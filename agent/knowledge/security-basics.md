# Fundamentos de Segurança da Informação

## 1. Conceitos fundamentais

### Vulnerabilidade
Fraqueza em um software, sistema, configuração ou processo que pode ser explorada e causar algum prejuízo.

Exemplo: uma aplicação que monta consultas SQL concatenando diretamente dados fornecidos pelo usuário.

### Ameaça
Circunstância, evento ou agente com potencial de explorar uma vulnerabilidade e causar danos.

Exemplo: um atacante tentando manipular uma consulta SQL de uma aplicação.

### Risco
Combinação da probabilidade de uma ameaça explorar uma vulnerabilidade com o impacto que isso pode causar.

O risco deve considerar o contexto, os controles existentes e as evidências disponíveis.

## 2. Tríade CIA

A tríade CIA representa três princípios fundamentais da segurança da informação.

### Confidencialidade
Garante que informações sejam acessadas somente por pessoas ou sistemas autorizados.

Exemplo de violação: exposição de dados pessoais a usuários sem permissão.

### Integridade
Garante que informações permaneçam corretas e não sejam alteradas indevidamente.

Exemplo de violação: modificação não autorizada de registros em um banco de dados.

### Disponibilidade
Garante que sistemas e informações estejam acessíveis quando necessários.

Exemplo de violação: indisponibilidade de um serviço causada por falha ou ataque.

Uma vulnerabilidade pode afetar um ou mais desses princípios.

## 3. Referências de segurança

### CWE — Common Weakness Enumeration
Catálogo de tipos de fraquezas existentes em software e hardware.

Utilize CWE para identificar e classificar tecnicamente a natureza de uma falha.

Exemplo: CWE-89 — Improper Neutralization of Special Elements used in an SQL Command (SQL Injection).

### OWASP
Organização que publica orientações, padrões e materiais para melhorar a segurança de aplicações.

Utilize referências OWASP para contextualizar riscos comuns em aplicações web e orientar medidas de prevenção.

### MITRE ATT&CK
Base de conhecimento que organiza táticas, técnicas e procedimentos utilizados por adversários em ambientes digitais.

Utilize MITRE ATT&CK para relacionar uma vulnerabilidade a comportamentos de ameaça somente quando houver justificativa técnica.

Não confunda as referências:

- CWE descreve tipos de fraquezas.
- OWASP organiza riscos e orientações de segurança para aplicações.
- MITRE ATT&CK descreve comportamentos e técnicas de adversários.

## 4. Boas práticas de desenvolvimento seguro

- Validar entradas de dados conforme o contexto de uso.
- Utilizar consultas parametrizadas para interações com bancos de dados.
- Aplicar o princípio do menor privilégio.
- Armazenar senhas com algoritmos apropriados de hash e salt.
- Proteger segredos e credenciais fora do código-fonte.
- Manter dependências e componentes atualizados.
- Tratar erros sem expor informações internas ou sensíveis.
- Registrar eventos relevantes sem armazenar dados secretos desnecessários.
- Realizar testes de segurança durante o desenvolvimento.
- Manter backups e procedimentos de recuperação.
- Adotar configurações seguras por padrão.
- Revisar permissões, autenticação e autorização.
- Aplicar defesa em profundidade, evitando depender de uma única proteção.

## 5. Princípios para análise de vulnerabilidades

- Trabalhar somente em sistemas próprios, autorizados ou laboratórios controlados.
- Entender o contexto e o escopo antes de sugerir testes.
- Priorizar análise de código e validações locais.
- Sustentar descobertas com evidências verificáveis.
- Diferenciar fatos, hipóteses e informações desconhecidas.
- Recomendar correções proporcionais ao risco.
- Validar as correções antes de declarar uma falha resolvida.
- Não inventar resultados, referências ou evidências.
