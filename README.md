# Gree AC Local para SmartThings

Driver SmartThings Edge que controla ar-condicionado Gree com Wi-Fi pela rede local. O hub fala direto com o aparelho: sem nuvem da Gree, sem servidor e sem ponte.

Projeto independente, sem vínculo com a Gree ou a Samsung.

## Funções

| Função | Valores |
|---|---|
| Ligar e desligar | – |
| Modo | automático, frio, seco, ventilar |
| Temperatura ajustada | 16 a 30 °C, de 1 em 1 |
| Ventilador | automático, baixo, médio, alto |
| Sono | ligado, desligado |
| Temperatura do ambiente | medida pelo próprio ar, quando ele informa |

- O estado é lido a cada 30 segundos. Mudanças feitas pelo controle remoto aparecem nesse intervalo.
- O aparelho é identificado pelo MAC. Se o IP mudar, o driver o procura de novo na rede.
- Após 3 leituras seguidas com falha, o ar aparece como offline; ele volta sozinho quando responder.

Ao entrar no modo automático, o próprio ar pode mudar a velocidade do ventilador.

O Sono aparece como um segundo interruptor do mesmo aparelho:

- Ativar o Sono também liga o ar, porque o aparelho ignora esse comando quando está desligado.
- Desativar o Sono mantém o ar ligado.
- O próprio ar encerra o Sono ao ser desligado ou ao entrar no modo ventilar. O driver relê o estado 2 segundos após cada comando para mostrar isso.

O modo quente não é oferecido, porque o driver foi feito para modelos só frio. Turbo, silencioso, luz e aletas ainda não são controlados.

## O que foi testado

| Item | Situação |
|---|---|
| Ar | Dois Gree GWC09 Auto Inverter (9.000 BTU/h, 220 V) |
| Firmware do Wi-Fi | V1.45 e V1.28, ambos com AES-GCM |
| Hub | Hub embutido em uma TV Samsung Neo QLED 50", firmware 000.062.00014 |
| Descoberta e leitura de estado | Funcionam nos aparelhos reais |
| Ligar, desligar, modo, temperatura e ventilador | Comandos enviados pelo SmartThings e conferidos direto em um dos aparelhos (firmware V1.45) |
| Sono | Ativar, desativar e desligar o ar com o Sono ativo, pelo SmartThings, no aparelho com firmware V1.45 |
| Firmwares antigos (AES-ECB) | Testados só com um ar simulado |

## Requisitos

- Hub SmartThings com suporte a drivers Edge e a aparelhos de rede local.
- Ar Gree já conectado ao Wi-Fi pelo app GREE+.
- Hub e ar na mesma rede local, sem isolamento entre aparelhos.
- [SmartThings CLI](https://github.com/SmartThingsCommunity/smartthings-cli) para instalar.

## Instalação

Não há convite público de canal. Cada pessoa publica o driver em um canal próprio.

1. Instale a CLI. O primeiro comando abre o login da conta Samsung no navegador.

   ```
   npm install -g @smartthings/cli
   ```

2. Crie um canal e inscreva o seu hub nele. Os comandos perguntam o que falta.

   ```
   smartthings edge:channels:create
   smartthings edge:channels:enroll
   ```

3. Na raiz deste repositório, publique e instale o driver.

   ```
   smartthings edge:drivers:package driver --install
   ```

4. No app SmartThings, abra **Dispositivos → + → Buscar nas proximidades**. Cada ar aparece como `Ar Gree XXXX`, com o final do MAC.

Para atualizar, repita o passo 3.

## Testes

Os testes usam o Lua embutido no [Neovim](https://neovim.io) e carregam o código real do driver com o SDK da SmartThings simulado.

```
nvim -l test/run.lua
```

Para ler também aparelhos reais, passe os IPs. Esse modo só consulta o estado e nunca envia comandos.

```
nvim -l test/run.lua 192.168.0.10 192.168.0.11
```

## Estrutura

| Arquivo | Conteúdo |
|---|---|
| `driver/src/init.lua` | Integração com o SmartThings: descoberta, leitura e comandos |
| `driver/src/gree.lua` | Protocolo local da Gree |
| `driver/src/aes.lua` | AES-128 (ECB e GCM) e base64 em Lua puro |
| `driver/src/bits.lua` | Operadores de bits do Lua 5.3 |
| `driver/profiles/gree-ac.yml` | Capacidades exibidas no app |
| `test/run.lua` | Testes |

## Como funciona

O ar escuta mensagens JSON cifradas na porta UDP 7000:

1. **scan**: o driver envia uma busca em broadcast, e cada ar responde com o seu MAC.
2. **bind**: o driver pede a chave do aparelho, usando uma chave genérica igual em todos os Gree. Ele tenta AES-GCM e depois AES-ECB.
3. **status** e **cmd**: leitura e comandos, cifrados com a chave do aparelho, que fica só na memória do hub.

Como a chave genérica é pública, qualquer aparelho na mesma rede pode controlar o ar. Isso é do protocolo da Gree, não deste driver. Mantenha visitantes em uma rede separada.

## Problemas comuns

| Sintoma | O que verificar |
|---|---|
| A busca não encontra o ar | Ar e hub na mesma rede; ar funcionando no GREE+; isolamento de Wi-Fi desligado no roteador |
| O ar fica offline | Energia do ar, sinal do Wi-Fi e hub ligado |
| A temperatura do ambiente parece alta | O sensor fica no próprio aparelho, perto do teto |

Para ver o log do driver:

```
smartthings edge:drivers:logcat
```
