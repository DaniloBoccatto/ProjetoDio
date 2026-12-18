# Auditoria de autenticação com Medusa e Kali Linux

**Desafio prático de cibersegurança — Digital Innovation One (DIO)**

Este projeto registra minha experiência de aprendizagem em auditoria de autenticação, utilizando Kali Linux, Medusa, Metasploitable 2 e DVWA. O objetivo foi compreender como credenciais fracas e configurações inseguras podem comprometer serviços de rede, validar os resultados dos testes e identificar medidas de proteção.

> **Escopo ético:** todos os testes documentados foram realizados exclusivamente em máquinas virtuais próprias, em uma rede de laboratório controlada. As credenciais dos arquivos deste repositório são exemplos do ambiente vulnerável e não devem ser usadas em sistemas reais.

## Sumário

- [1. Fundamentos e ferramentas](#1-fundamentos-e-ferramentas)
- [2. Configuração do ambiente](#2-configuração-do-ambiente)
- [3. Reconhecimento de rede](#3-reconhecimento-de-rede)
- [4. Criação de wordlists](#4-criação-de-wordlists)
- [5. Auditoria de autenticação FTP](#5-auditoria-de-autenticação-ftp)
- [6. Formulário web com DVWA](#6-formulário-web-com-dvwa)
- [7. Medusa e SMB](#7-medusa-e-smb)
- [8. Mitigação](#8-mitigação)
- [9. Resultados e encerramento](#9-resultados-e-encerramento)
- [10. Estrutura e referências](#10-estrutura-e-referências)

## 1. Fundamentos e ferramentas

### Introdução e principais tipos de ataques

A autenticação é um componente essencial da segurança dos sistemas. Durante as aulas, estudei diferentes técnicas que exploram senhas previsíveis ou reutilizadas.

| Técnica | Característica |
| --- | --- |
| Brute force | Tentativa sistemática de múltiplas combinações até identificar uma credencial válida. |
| Dictionary attack | Utilização de uma lista predefinida de senhas candidatas, chamada wordlist. |
| Password spraying | Teste de uma mesma senha, ou poucas senhas, em várias contas. |
| Credential stuffing | Reutilização de credenciais previamente comprometidas em outros serviços. |

A diferença entre essas técnicas está na origem das credenciais e na distribuição das tentativas. Múltiplas falhas em uma única conta e uma senha testada em várias contas são padrões de risco distintos.

### Ferramentas estudadas nas aulas

| Aula | Aprendizado |
| --- | --- |
| Hydra no Kali Linux | Auditoria de autenticação em diferentes protocolos. |
| Ncrack no Kali Linux | Testes de autenticação em serviços de rede. |
| John no Kali Linux | Auditoria de senhas a partir de hashes em ambiente autorizado. |
| WPScan no Kali Linux | Avaliação de segurança direcionada a instalações WordPress. |
| Patator no Kali Linux | Ferramenta modular para testes de autenticação. |
| Medusa | Auditoria de autenticação em serviços como FTP, HTTP e SMB. |

O Medusa foi a ferramenta principal deste projeto. Também utilizei Nmap, cURL, o navegador e SMBClient para reconhecimento e validação independente dos resultados. As demais ferramentas foram abordadas como conteúdo de estudo, sem atribuir a elas resultados práticos não registrados.

## 2. Configuração do ambiente

### Ambiente com Kali Linux e Metasploitable 2

Utilizei o Oracle VirtualBox para criar um laboratório de duas máquinas virtuais:

- **Kali Linux:** sistema utilizado para os testes e análises.
- **Metasploitable 2:** sistema propositalmente vulnerável, com serviços de rede e a aplicação DVWA.

Adaptei a topologia proposta no desafio, utilizando o modo **Rede Interna** do VirtualBox (nome `intnet`), em vez do modo Host-only. O Kali também possui um adaptador NAT para acesso à internet. O Metasploitable permanece conectado apenas à rede interna.

| Máquina | Interface | Modo de rede | IPv4 |
| --- | --- | --- | --- |
| Kali Linux | eth0 | NAT | 10.0.2.15 (DHCP) |
| Kali Linux | eth1 | Rede interna | 192.168.100.20/24 |
| Metasploitable 2 | eth0 | Rede interna | 192.168.100.10/24 |

```mermaid
flowchart TD
    I["Internet"] --- N["NAT"]
    N --- K["Kali Linux<br/>eth0: 10.0.2.15<br/>eth1: 192.168.100.20"]
    K --- R["Rede interna intnet<br/>192.168.100.0/24"]
    R --- M["Metasploitable 2<br/>eth0: 192.168.100.10"]
```

### Alcançando a máquina vulnerável: diagnóstico e solução

Inicialmente, o Metasploitable apresentava apenas IPv6 na interface de rede. O Kali estava conectado somente ao NAT e, por isso, não se comunicava com o alvo pela rede interna.

Identifiquei as interfaces com os comandos:

```bash
# Metasploitable 2
ifconfig -a

# Kali Linux
ip a
ip route
nmcli connection show
```

Após habilitar o segundo adaptador do Kali, configurei os endereços temporariamente. No Metasploitable:

```bash
sudo ifconfig eth0 192.168.100.10 netmask 255.255.255.0 up
```

No Kali, o endereço temporário de eth1 desapareceu e a rota da rede de laboratório deixou de constar na tabela de roteamento. Corrigi a situação configurando o NetworkManager de forma persistente:

```bash
sudo nmcli connection modify "Wired connection 2" \
  connection.interface-name eth1 \
  ipv4.method manual \
  ipv4.addresses 192.168.100.20/24 \
  ipv4.never-default yes \
  connection.autoconnect yes

sudo nmcli connection up "Wired connection 2"
```

Após a correção, executei:

```bash
ping -c 4 192.168.100.10
```

**Resultado real do teste:**

```text
4 packets transmitted, 4 received, 0% packet loss
rtt min/avg/max/mdev = 0.729/0.972/1.283/0.202 ms
```

A comunicação foi confirmada com 0% de perda de pacotes e latência média de 0,972 ms.

Ao reiniciar o Metasploitable, o IPv4 temporário voltou a desaparecer. Como solução de persistência, estudamos a configuração estática em `/etc/network/interfaces`:

```text
auto eth0
iface eth0 inet static
    address 192.168.100.10
    netmask 255.255.255.0
```

A confirmação da persistência após nova reinicialização não foi registrada. O endereço, entretanto, estava ativo durante os testes seguintes. O Metasploitable não necessita de gateway para o segmento interno.

## 3. Reconhecimento de rede

Realizei um reconhecimento direcionado com Nmap 7.99 para identificar as versões dos serviços relevantes ao desafio:

```bash
nmap -sV -p 21,22,80,445,139 192.168.100.10
```

| Porta TCP | Estado | Serviço | Versão identificada |
| --- | --- | --- | --- |
| 21 | open | FTP | vsftpd 2.3.4 |
| 22 | open | SSH | OpenSSH 4.7p1 Debian 8ubuntu1 |
| 80 | open | HTTP | Apache httpd 2.2.8 (Ubuntu) DAV/2 |
| 139 | open | NetBIOS/SMB | Samba smbd 3.X–4.X |
| 445 | open | NetBIOS/SMB | Samba smbd 3.X–4.X |

O host estava ativo e as cinco portas selecionadas estavam abertas. Trata-se de uma varredura direcionada, não de uma comprovação de que apenas cinco portas existem na máquina.

![Resultado do Nmap com as portas 21, 22, 80, 139 e 445 abertas](images/nmap-scan.webp)

*Figura 1 — Reconhecimento de serviços no endereço privado do laboratório.*

## 4. Criação de wordlists

Nas aulas **Criando Arquivos de Usuários e Senhas Comuns**, **Criação de Wordlists** e **Criando uma Lista de Usuários**, aprendi a estruturar listas de entrada, com um valor por linha, para avaliar a presença de credenciais fracas em um laboratório.

Os arquivos finais utilizados no exercício SMB estão incluídos neste repositório:

| Arquivo | Conteúdo | Quantidade |
| --- | --- | ---: |
| [users.txt](wordlists/users.txt) | Usuários fictícios/de laboratório | 3 |
| [pass.txt](wordlists/pass.txt) | Senhas de exemplo do laboratório | 4 |

![Arquivo de usuários](images/wordlist-users.webp)

*Figura 2 — Lista de usuários criada no editor Mousepad.*

![Arquivo de senhas](images/wordlist-passwords.webp)

*Figura 3 — Lista de senhas criada no editor Mousepad.*

As listas representam 12 combinações possíveis (3 × 4). Elas foram transcritas das capturas finais do exercício SMB. As listas usadas em tentativas anteriores de DVWA tinham conteúdo diferente.

## 5. Auditoria de autenticação FTP

O FTP é um protocolo estudado no desafio por sua utilização de credenciais e pela possibilidade de configurações inseguras. No ambiente de laboratório, a porta 21 estava aberta e o Nmap identificou o serviço vsftpd 2.3.4.

A presença de um serviço aberto não comprova que uma senha foi descoberta. Neste projeto, a evidência disponível confirma a detecção do FTP, mas não uma auditoria de autenticação concluída ou um acesso validado.

Como medidas de proteção, recomenda-se substituir FTP tradicional por alternativas criptografadas, como SFTP, restringir o acesso ao serviço e monitorar falhas de autenticação.

## 6. Formulário web com DVWA

### Ataques de força bruta em formulários de login web

A aplicação DVWA (Damn Vulnerable Web Application) disponibiliza um ambiente de estudo de vulnerabilidades web. A versão exibida no meu laboratório foi a **1.0.7**.

Analisei a página de login com o cURL:

```bash
curl -i http://192.168.100.10/dvwa/login.php
```

| Informação observada | Resultado |
| --- | --- |
| Página de login | HTTP 200 OK |
| Método do formulário | POST |
| Campos | username, password e Login |
| Sessão | Cookie PHPSESSID |
| Nível de segurança observado | high |

### Utilizando o Medusa para simular combinações de acesso

Na primeira tentativa, utilizei o módulo HTTP com opções que ele não reconhecia. O Medusa retornou mensagens de sucesso, mas também avisos como:

```text
WARNING: Invalid method: PAGE.
WARNING: Invalid method: FORM.
WARNING: Invalid method: FAIL=Login failed.
```

Esses resultados não foram considerados evidência de autenticação válida, pois o formulário não estava sendo processado corretamente.

Consultei a ajuda do módulo mais adequado à página:

```bash
medusa -M web-form -q
```

O ambiente utilizava Medusa 2.3 e o módulo web-form 2.1. A tentativa com o módulo correto recebeu o seguinte erro:

```text
ERROR: The answer was NOT successfully received,
understood, and accepted
error code 302
```

HTTP 302 representa um redirecionamento. A hipótese identificada foi que o módulo não conseguiu interpretar a resposta de redirecionamento do DVWA para distinguir uma credencial válida de uma inválida. Não considerei essa hipótese uma confirmação definitiva sem analisar toda a sequência de requisições.

### Validação do acesso web

O acesso ao DVWA foi validado no navegador com a conta padrão disponibilizada pelo próprio laboratório. A aplicação mostrou a mensagem **You have logged in as 'admin'**, com nível de segurança high.

![Tela do DVWA confirmando sessão autenticada como admin](images/dvwa-login.webp)

*Figura 4 — Acesso ao DVWA confirmado no navegador.*

A captura comprova uma sessão autenticada, mas não comprova que a autenticação tenha sido obtida por meio do Medusa. Essa distinção evita falsos positivos na documentação.

## 7. Medusa e SMB

### Ataque em cadeia: enumeração SMB e password spraying

SMB (Server Message Block) é um protocolo de compartilhamento de recursos de rede. A aula apresentou a relação entre enumeração de usuários, senhas fracas e validação de acesso em serviços SMB.

No laboratório, a descoberta das portas 139 e 445 orientou o estudo do serviço. Para a simulação de autenticação, utilizei as três contas e quatro senhas de exemplo documentadas na seção 4.

A execução registrada com o Medusa utilizou o módulo **smbnt**. O resultado apresenta uma tentativa de auditoria baseada em dicionário, com as senhas testadas por conta. Embora a aula trate de password spraying, o registro não permite classificá-lo como uma rodada pura de uma única senha distribuída por todas as contas.

### Simulando um cenário corporativo mal configurado

O Medusa reportou uma combinação válida para a conta de laboratório `msfadmin`, acompanhada da indicação:

```text
ACCOUNT FOUND: [smbnt]
[SUCCESS (ADMIN$ - Access Allowed)]
```

Esse resultado ilustra o risco de manter credenciais previsíveis ou padrões em serviços de rede. O aviso sobre ADMIN$ é um resultado reportado pela ferramenta; ele não comprova, sozinho, o controle administrativo integral da máquina.

### Testando o acesso utilizando SMBClient

Em seguida, utilizei o SMBClient para validar a autenticação e listar os compartilhamentos disponíveis. A listagem retornou:

| Compartilhamento | Tipo |
| --- | --- |
| print$ | Disk |
| tmp | Disk |
| opt | Disk |
| IPC$ | IPC |
| ADMIN$ | IPC |
| msfadmin | Disk |

A resposta também identificou o grupo WORKGROUP e o servidor METASPLOITABLE. O SMBClient indicou Samba 3.0.20-Debian e reconexão utilizando SMB1 para a listagem do grupo de trabalho.

![Resultado do Medusa em SMB e validação de compartilhamentos com SMBClient](images/medusa-smb.webp)

*Figura 5 — Sucesso reportado pelo Medusa e listagem de compartilhamentos por SMBClient.*

A evidência confirma a listagem de recursos após a autenticação. Não foram documentadas leitura, alteração ou extração de arquivos compartilhados, nem uma enumeração completa da lista de usuários do servidor.

## 8. Mitigação

A atividade demonstrou que auditoria de autenticação precisa estar associada a medidas de prevenção, detecção e resposta.

| Risco | Recomendação |
| --- | --- |
| Credenciais padrão ou fracas | Alterar padrões de fábrica, utilizar senhas longas e únicas e impedir senhas conhecidamente comprometidas. |
| Brute force e dictionary attack | Limitar tentativas, aplicar atrasos progressivos e monitorar falhas repetidas. |
| Password spraying | Correlacionar tentativas em diferentes contas e origens, evitando depender apenas de bloqueios individuais. |
| Credential stuffing | Utilizar autenticação multifator quando suportada e não reutilizar senhas. |
| FTP sem criptografia | Migrar para SFTP e restringir exposição. |
| Formulário web inseguro | Utilizar HTTPS, validação no servidor, proteção de sessões e controles de autenticação. |
| SMB legado | Desabilitar SMB1 quando possível, atualizar servidores e restringir acesso por firewall. |
| Permissões excessivas | Aplicar o princípio do menor privilégio e revisar compartilhamentos. |
| Falta de visibilidade | Centralizar logs e criar alertas de autenticação e comportamento anômalo. |

Essas medidas são propostas de mitigação; não houve um teste posterior de eficácia das proteções no ambiente documentado.

## 9. Resultados e encerramento

| Atividade | Situação |
| --- | --- |
| Configuração de duas VMs e rede interna | Concluída |
| Comunicação IPv4 entre as máquinas | Validada por ping |
| Configuração permanente do Kali | Aplicada via NetworkManager |
| Persistência do IPv4 do Metasploitable | Solução documentada; reinicialização não validada |
| Reconhecimento com Nmap | Cinco portas selecionadas confirmadas |
| Criação de wordlists | Concluída |
| FTP | Serviço identificado; autenticação não comprovada |
| DVWA | Acesso no navegador comprovado |
| Medusa em formulário web | Testado; erro HTTP 302, sucesso não confirmado |
| Medusa em SMB | Resultado de sucesso registrado |
| Validação SMBClient | Listagem de compartilhamentos comprovada |
| Recomendações de mitigação | Documentadas |

### Conclusão e conhecimentos adquiridos

O desenvolvimento do projeto foi importante para transformar o conteúdo das aulas em situações práticas. Aprendi a configurar máquinas virtuais, identificar interfaces e problemas de conectividade, utilizar wordlists, reconhecer serviços com Nmap e interpretar resultados de ferramentas de auditoria.

O principal aprendizado foi que a mensagem de sucesso de uma ferramenta automatizada não deve ser interpretada isoladamente. O problema de configuração no DVWA e o redirecionamento HTTP 302 demonstraram a necessidade de analisar protocolos, consultar a documentação e validar evidências. No SMB, a combinação do resultado do Medusa com a listagem obtida pelo SMBClient permitiu uma verificação adicional.

A experiência também reforçou os riscos de senhas padrão, protocolos legados e configurações inadequadas. O objetivo da atividade não foi somente estudar ataques, mas compreender como reduzir esses riscos e construir uma postura defensiva, ética e responsável.

## 10. Estrutura e referências

```text
.
├── README.md
├── images/
│   ├── nmap-scan.webp
│   ├── wordlist-users.webp
│   ├── wordlist-passwords.webp
│   ├── dvwa-login.webp
│   └── medusa-smb.webp
└── wordlists/
    ├── users.txt
    └── pass.txt
```

### Referências de estudo

- [DIO — Digital Innovation One](https://www.dio.me/)
- [Material do desafio — Criando um Ataque Brute Force de senhas com Medusa e Kali Linux](https://hermes.dio.me/files/assets/2dd3d3ad-b7e5-4325-8d1d-ddd8e7205fea.pdf)
- [Kali Linux](https://www.kali.org/)
- [VirtualBox](https://www.virtualbox.org/)
- [Metasploitable 2 — Rapid7](https://docs.rapid7.com/metasploit/metasploitable-2/)
- [DVWA](https://github.com/digininja/DVWA)
- [Medusa](https://github.com/jmk-foofus/medusa)
- [Nmap — manual oficial](https://nmap.org/book/)
- [GitHub — documentação Markdown](https://docs.github.com/pt/get-started/writing-on-github/getting-started-with-writing-and-formatting-on-github/basic-writing-and-formatting-syntax)

---

**Autor:** Danilo Boccatto — estudante de Ciência da Computação.

Projeto desenvolvido como parte do desafio prático de cibersegurança da DIO.
