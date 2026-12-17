// Gmail add-on: when you open an email, it is sent to the Python server
// (python email_phishing_detector.py --server, or web_app.py) and the result is shown in the side panel.
// Gmail add-ons can only be written in Apps Script (JavaScript), so this file just
// passes the email along - the actual checks are all in email_phishing_detector.py.

var SERVER_URL = 'https://YOUR-SERVER-ADDRESS/api/scan';  // your server's https address

function onGmailMessageOpen(e) {
  GmailApp.setCurrentMessageAccessToken(e.gmail.accessToken);
  var message = GmailApp.getMessageById(e.gmail.messageId);

  var response = UrlFetchApp.fetch(SERVER_URL, {
    method: 'post',
    contentType: 'text/plain',
    payload: message.getRawContent(),
    muteHttpExceptions: true
  });
  var result = JSON.parse(response.getContentText());

  var section = CardService.newCardSection()
    .addWidget(CardService.newTextParagraph().setText('<b>Risk score: ' + result.score + '/100</b>'));
  result.indicators.forEach(function (indicator) {
    section.addWidget(CardService.newTextParagraph().setText(indicator.replace(/</g, '&lt;')));
  });

  return CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader().setTitle(result.verdict))
    .addSection(section)
    .build();
}
