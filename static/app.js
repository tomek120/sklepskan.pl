// Elementy strony, które zmieniamy podczas analizy.
const form = document.querySelector('#scan-form');
const button = document.querySelector('#submit');
const progress = document.querySelector('#progress');
const errorMessage = document.querySelector('#error');
const result = document.querySelector('#result');
const emptyState = document.querySelector('#empty');
const addressInput = document.querySelector('#address');
const token = document.querySelector('meta[name="csrf-token"]').content;

function downloadReport(report) {
  // Blob to plik w pamięci przeglądarki. Nie trzeba zapisywać go na serwerze.
  const file = new Blob([JSON.stringify(report, null, 2)], {type: 'application/json'});
  const url = URL.createObjectURL(file);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'sklepskan-raport.json';
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function analyzeShop(event) {
  // Zatrzymujemy zwykłe wysłanie formularza, żeby strona się nie przeładowała.
  event.preventDefault();
  if (button.disabled) return;
  button.disabled = true;
  button.textContent = 'Sprawdzanie…';
  progress.hidden = false;
  errorMessage.hidden = true;
  result.replaceChildren();
  emptyState.hidden = true;

  try {
    // POST przekazuje dane do Flask. await czeka na odpowiedź bez zamrażania strony.
    const response = await fetch('/analyze', {
      method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-CSRF-Token': token},
      body: JSON.stringify({address: addressInput.value})
    });
    const contentType = response.headers.get('Content-Type') || '';
    if (!contentType.includes('application/json')) {
      throw new Error('Serwer nie zwrócił raportu. Sprawdź komunikaty w terminalu.');
    }
    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.error || 'Nie udało się wykonać analizy.');
    }
    // To HTML naszego szablonu, nie surowa strona badanego sklepu.
    // Jinja po stronie Pythona escapuje wstawiane dane. Nie dodawaj tam filtra safe.
    result.innerHTML = data.html;
    result.focus();
    document.querySelector('#download').addEventListener('click', () => downloadReport(data.report));
  } catch (problem) {
    errorMessage.textContent = problem.message;
    if (problem instanceof TypeError) {
      errorMessage.textContent = 'Utracono połączenie. Sprawdź, czy serwer działa w terminalu. Analiza mogła nadal trwać.';
    }
    errorMessage.hidden = false;
    emptyState.hidden = false;
  } finally {
    // Powrót do stanu początkowego zarówno po sukcesie, jak i błędzie.
    progress.hidden = true;
    button.disabled = false;
    button.textContent = 'Sprawdź sklep';
  }
}

form.addEventListener('submit', analyzeShop);
