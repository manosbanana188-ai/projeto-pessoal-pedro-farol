// Farol — abre a página de análise numa aba ao clicar no ícone.
// Sem permissões: não lê abas, páginas, e-mails nem histórico.
chrome.action.onClicked.addListener(function () {
  chrome.tabs.create({ url: chrome.runtime.getURL('analisar.html') });
});
