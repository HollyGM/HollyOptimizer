# Histórico de mudanças

Todas as alterações relevantes do HollyOptimizer serão registradas neste arquivo.
O formato segue o [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e o projeto usa [Versionamento Semântico](https://semver.org/lang/pt-BR/).

## [Não publicado]

### Planejado

- Empacotamento público assinado e notarizado para distribuição fora da máquina de desenvolvimento.

## [0.9.1] - 2026-12-23

### Corrigido

- **O Mapa do espaço e o vigia somavam como separadas as cópias que dividem o mesmo espaço no disco.** Uma pasta do Google Drive aparecia com dezenas de gigabytes e, apagada, quase nada voltava. Cada conjunto de cópias agora conta uma vez só.
- O espaço não identificado ficava escondido por essa soma inflada e aparecia como zero.

### Alterado

- Cada item do mapa mostra também quanto espaço libera se for apagado, e o vigia avisa com base nesse valor.
- O aviso sobre os envios do Google Drive também usa o espaço real e explica que podem ser sobras de envios que falharam.
- O mapa inclui os recursos que o macOS baixa sozinho, como simuladores, vozes e traduções.

## [0.9.0] - 2026-12-23

### Adicionado

- **Vigia do espaço**: com o app fechado, confere o espaço livre a cada hora e mede o disco uma vez por dia. Avisa por notificação quando uma categoria conhecida chega a 10 GB, quando uma categoria ou um aplicativo cresce 10 GB, quando o espaço livre fica abaixo da meta e quando há muito espaço não identificado. No máximo uma notificação por dia. Só mede: nunca apaga nada. O app pergunta uma vez se pode ligar, e há uma chave no Dashboard.
- **Mapa do espaço** no Dashboard: os 15 maiores itens acima de 1 GB, somados por aplicativo, e quanto do disco não foi identificado. É só consulta. A medição usa metadados, não baixa arquivos da nuvem e não entra em aparelhos conectados.
- **Instalações no iPhone/iPad**: limpeza da pasta em que o Xcode guarda cópias para reinstalar aplicativos no aparelho. Ela pode passar de 100 GB, e o app não a mostrava.
- **Xcode: suporte a iPhone/iPad** deixou de ser só medido e pode ir para a Lixeira.
- **Dados dos simuladores**: botão próprio, com confirmação, que usa o comando oficial da Apple. É definitivo, não passa pela Lixeira e fica registrado no Histórico.
- **Google Drive: envios em andamento**: a pasta é medida e, acima de 5 GB, o app explica o que fazer. Nunca é apagada.
- "Mostrar no Finder" nos itens listados pelo app.
- `LOCAL_CODESIGN_IDENTITY` no `build.sh`: assinatura fixa para uso próprio, para o macOS não pedir de novo o Acesso Total ao Disco a cada versão.

### Alterado

- As três limpezas do Xcode nunca entram na "Varredura Completa" nem na limpeza em lote do Terminal. O usuário escolhe cada uma.
- O botão do Homebrew agora diz o que faz: "Limpar downloads e versões antigas".

### Corrigido

- **Item ignorado por segurança aparecia como "0 B".** Agora cada um tem nome, tamanho e motivo.
- Pasta bloqueada pelo macOS aparece como "tamanho desconhecido", e não como vazia.
- **A limpeza do Homebrew podia quebrar ambientes Python** que usam uma versão antiga. O app agora procura esses ambientes, preserva a versão e diz qual deles depende dela. Se a busca não terminar, nenhum Python antigo é removido.
- A limpeza do Homebrew também removia fórmulas órfãs sem avisar. Isso agora só acontece no botão próprio.

## [0.8.1] - 2026-10-27

### Corrigido

- **Desinstalar um app instalado por .pkg (Google Docs/Drive/Sheets, Microsoft Office, iWork) falhava com "O macOS bloqueou um item protegido".** Esses bundles pertencem ao root; a API nativa da Lixeira recusa movê-los e o desinstalador deveria repetir a operação com a autenticação de administrador do macOS. A repetição nunca acontecia porque ela procurava os marcadores brutos do erro na mensagem amigável devolvida por `move_to_trash`. A classificação de erro de permissão passou a ser compartilhada (`is_trash_permission_failure`), com teste usando a mensagem real.
- A varredura mostrava "acesso limitado a alguns locais" quando o único ocorrido era a própria política de segurança preservando um item (pacote, link ou item de outro dono dentro de um cache). Esses casos já aparecem na tabela como "preservado pela política de segurança" e não geram mais o aviso; ele fica reservado para falhas reais de acesso.

## [0.8.0] - 2026-10-27

### Adicionado

- Aba **Histórico e Desfazer**: cada lote de limpeza fica registrado localmente (caminho original, nome na Lixeira, tamanho) e um item pode ser devolvido ao lugar de origem enquanto estiver na Lixeira. A restauração exige que o item continue dentro de `~/.Trash`, que o caminho original esteja livre e dentro das áreas administradas, e nunca sobrescreve nada. Sem Acesso Total ao Disco o app avisa e indica "Colocar de Volta" no Finder.
- **Linha do tempo e "o que mais cresceu"**: cada varredura guarda o espaço livre e o tamanho por categoria; o Dashboard compara com a anterior e explica o que compõe os "Dados do Sistema" neste Mac.
- **Selo de uso por categoria** — "aberto agora", "usado hoje", "parado há N dias" — a partir dos apps em execução (NSWorkspace), dos processos (`ps`) e da última mudança nas pastas. Xcode DerivedData, Homebrew, Gradle e Playwright ficam bloqueados enquanto a ferramenta roda; a checagem é refeita no momento da limpeza.
- Novas categorias reversíveis: caches do pnpm, Yarn, Bun, uv, Go, CocoaPods, Homebrew e navegadores do Playwright, e **caches de apps Electron** (VS Code, Slack, Discord, Notion, Claude…): o cache de um app aberto fica de fora (arquivo de lock do Chromium ou nome do app em execução) e a limpeza recusa um app que abriu depois da varredura.
- Novo inventário, apenas medido: modelos de IA (Hugging Face, Ollama, LM Studio), dados do Claude Code, ambientes do Claude Desktop e dados do Codex.
- **Avisos no Dashboard**: meta de espaço livre configurável (10 a 200 GB) com aviso abaixo dela e alerta de disco praticamente cheio; tamanho e quantidade de itens na Lixeira; apps em loop de travamento (3 ou mais relatórios nas últimas 24 h).
- **Inicialização**: itens que não estavam na varredura anterior recebem o selo "novo".
- **Desinstalador**: data do último uso registrada pelo macOS (Spotlight) em cada app, "aberto agora" para os que estão rodando e filtro "só apps sem uso há 90+ dias".
- **Segurança**: nova checagem somente leitura de navegadores abertos com porta de depuração remota (`--remote-debugging-port`/`--remote-debugging-pipe`), o canal usado por automações e por ladrões de sessão.
- **Memória**: indicador "Pronto para tarefa pesada?" (memória disponível, swap e pressão) e o botão **Fechar**, que faz o mesmo pedido de ⌘Q ao app, ao lado de **Encerrar**.

### Corrigido

- Categorias nomeadas que vivem dentro de outra (o cache do pip dentro de `~/Library/Caches`, os relatórios de travamento dentro de `~/Library/Logs`) eram contadas duas vezes no total e, numa limpeza conjunta, a segunda categoria falhava porque a primeira já tinha movido a pasta. Agora a categoria dona é a única que conta e limpa.
- "Relatórios de Travamento" apontava para `~/Library/Application Support/CrashReporter`, que guarda preferências e não relatórios; passou a cobrir `~/Library/Logs/DiagnosticReports` e `~/Library/Logs/CrashReporter`.

### Testes

- 24 novos testes: preferências, detecção de uso, delegação entre categorias, bloqueio por ferramenta aberta (na varredura e na limpeza), caches Electron, registro e restauração do histórico (inclusive sem Acesso Total ao Disco), avisos do Dashboard, último uso dos apps, Fechar com identidade revalidada, itens novos de inicialização, navegador com controle remoto e a linha bloqueada na interface.

## [0.7.3] - 2026-10-02

### Segurança

- Remoções de duplicados são serializadas para impedir que duas solicitações simultâneas removam cópias opostas e deixem o conjunto sem um arquivo preservado.

### Corrigido

- Varreduras repetidas de arquivos grandes e duplicados mantêm o progresso e o botão de cancelamento até a conclusão da solicitação atual, mesmo quando o backend ainda informa a conclusão anterior.
- A ordenação de duplicados preserva cada conjunto com seu cabeçalho SHA-256 e sua cópia protegida, usando o tamanho exato em bytes.
- Os cartões do Dashboard exibem o estado ainda não analisado antes da primeira varredura, em vez de indicar um carregamento contínuo.
- Caches de navegador que recebem alterações comuns após a análise podem ser enviados à Lixeira depois da revalidação completa, preservando o bloqueio de itens substituídos ou protegidos.
- A interface de terminal trata itens de início de sessão pela API própria, com confirmação, e rejeita números zero ou negativos na seleção de navegadores.
- O aplicativo compilado declara o macOS mínimo exigido pelos binários nativos embarcados, incluindo o Python.
- O build resolve a raiz do projeto antes de manipular artefatos e recusa arquitetura incompatível também em compilações locais.

### Testes

- Novas regressões comportamentais para progresso da interface, limpeza de caches, remoção concorrente de duplicados, menus de terminal e requisitos do bundle.

## [0.7.2] - 2026-09-30

### Segurança

- **A limpeza de caches agora valida todo o conteúdo de cada item antes de enviá-lo à Lixeira.** Antes, só o item de topo passava pela política de segurança e o restante era apenas somado ao tamanho; um diretório de cache com aparência segura podia conter um pacote de documento, um item gerenciado por serviço de nuvem, um link simbólico ou um item de outro proprietário e ser movido inteiro. Agora toda a subárvore é validada durante a varredura e revalidada imediatamente antes da movimentação: se algo protegido aparecer depois da varredura, a operação falha de forma segura e o item permanece no lugar.
- **Interface reforçada contra HTML injetado por nomes de arquivos e de aplicativos.** `escapeHtml` passou a escapar também aspas simples e duplas (a função é usada dentro de atributos entre aspas), os botões da aba de inicialização deixaram de usar `onclick` inline e uma Content Security Policy passou a bloquear scripts e manipuladores de evento inline, além de conexões de rede a partir do WebView.
- **O desinstalador não confia mais no nome do aplicativo enviado pela interface.** A busca de arquivos de suporte usa somente o bundle identifier e o nome registrados pela última listagem confiável de aplicativos.
- **O resumo por Apple Intelligence é descartado se alterar qualquer número.** Se o texto reescrito pelo modelo mudar, omitir ou inventar um valor (tamanhos, porcentagens ou contagens), ou vier vazio, o app volta ao resumo determinístico padrão.

### Alterado

- A política de remoção passou a aceitar itens dentro de `~/Library/Application Scripts`, pasta que o desinstalador já varria em busca de sobras (scripts de aplicativos com sandbox). A pasta raiz continua protegida.
- Dependências atualizadas: PyObjC 12.2.1 → 12.2.2 (os seis pacotes, que precisam subir juntos) e PyInstaller 6.22.0 → 6.22.3.
- Sete novos testes de segurança cobrem os itens acima.

## [0.7.1] - 2026-08-18

### Corrigido

- **Esvaziar Lixeira podia falhar com "Operação cancelada na autenticação do macOS"** logo após abrir o app, ou às vezes de forma intermitente. Causa: a nova checagem automática de Permissões (0.7.0) enviava um AppleEvent real ao Finder a cada abertura do app, o mesmo canal usado por Esvaziar Lixeira; se o usuário clicasse em Esvaziar enquanto essa checagem ainda estava em andamento, os dois pedidos concorrentes podiam colidir e o macOS reportava a ação real como cancelada.
  - A checagem automática ao abrir o app agora verifica **somente** Acesso Total ao Disco (um probe passivo, sem AppleEvent). Automação (Finder/System Events) só é testada quando o usuário abre a aba Permissões ou clica em "Verificar Novamente" — um gesto deliberado.
  - Toda chamada de Automação ao Finder ou ao System Events (Esvaziar Lixeira, itens de início de sessão, e a própria checagem de Permissões) agora é serializada por um lock dedicado por aplicativo-alvo, para que duas nunca corram ao mesmo tempo mesmo em cliques rápidos.

## [0.7.0] - 2026-08-18

### Adicionado

- Painel **Permissões**: verifica automaticamente, ao abrir o app, Acesso Total ao Disco e as duas autorizações de Automação (Finder e System Events) usadas pelo aplicativo, e leva o usuário direto ao painel correto dos Ajustes do Sistema para cada uma. Um aviso no Dashboard aparece sempre que algo precisa de atenção.
- Resumo por **Apple Intelligence** on-device (Foundation Models) no Dashboard: reescreve o resumo determinístico de uma varredura em uma frase mais natural, sem alterar nenhum número. Roda inteiramente no dispositivo, opcional, e falha em silêncio (volta ao resumo padrão) em qualquer Mac ou versão do macOS sem suporte.
- Duas novas categorias de limpeza reversível: cache do **Cargo** (Rust) e cache do **Gradle** (Android/Java), seguindo a mesma política de segurança das demais.
- Ordenação por "Dias Inativo" na aba Arquivos Grandes, para achar arquivos esquecidos e não só os maiores.

### Corrigido

- Itens rejeitados pela própria política de segurança (link simbólico, pacote de documento, item fora do escopo) eram registrados como "falha inesperada" no relatório de varredura; agora aparecem com uma mensagem correta de bloqueio por política.

## [0.6.2] - 2026-08-08

### Adicionado

- Nova identidade HollyOptimizer, com ícone e marca próprios.
- Auditoria somente leitura de aplicativos Apple Silicon, Intel, universais, web apps e scripts.
- Diagnóstico de chip, núcleos, memória unificada, Rosetta 2 e swap.
- Cobertura ampliada de caches, inicialização, navegadores, duplicados e itens de inventário manual.
- Testes de segurança e autoteste do bundle.

### Corrigido

- Validação das categorias selecionadas na limpeza do sistema.
- Tratamento seguro de snapshots locais do Time Machine como inventário, nunca limpeza automática.
- Proteções contra remoção de cookies, bancos de dados e caminhos sensíveis.
- Mensagens de permissão, acesso limitado e operações recusadas pelo macOS.

### Alterado

- Renomeação completa do antigo projeto MacBoster para HollyOptimizer.
- Build nativo para Apple Silicon com suporte opcional a `universal2`.
- Dependências atualizadas e fixadas para builds reproduzíveis.

[Não publicado]: https://github.com/HollyGM/HollyOptimizer/compare/v0.9.1...HEAD
[0.9.1]: https://github.com/HollyGM/HollyOptimizer/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/HollyGM/HollyOptimizer/compare/v0.8.1...v0.9.0
[0.8.1]: https://github.com/HollyGM/HollyOptimizer/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/HollyGM/HollyOptimizer/compare/v0.7.3...v0.8.0
[0.7.3]: https://github.com/HollyGM/HollyOptimizer/compare/v0.7.2...v0.7.3
[0.7.2]: https://github.com/HollyGM/HollyOptimizer/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/HollyGM/HollyOptimizer/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/HollyGM/HollyOptimizer/compare/v0.6.2...v0.7.0
[0.6.2]: https://github.com/HollyGM/HollyOptimizer/releases/tag/v0.6.2
