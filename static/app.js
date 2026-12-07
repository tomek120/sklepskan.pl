// Elementy strony, które zmieniamy podczas analizy.
const form = document.querySelector('#scan-form');
const button = document.querySelector('#submit');
const progress = document.querySelector('#progress');
const errorMessage = document.querySelector('#error');
const result = document.querySelector('#result');
const emptyState = document.querySelector('#empty');
const addressInput = document.querySelector('#address');
const token = document.querySelector('meta[name="csrf-token"]').content;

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
    const contentType = (response.headers.get('Content-Type') || '').split(';')[0];
    if (!response.ok) {
      const error = contentType === 'application/json' ? await response.json() : {};
      throw new Error(error.error || 'Nie udało się wykonać analizy.');
    }
    if (contentType !== 'text/html') {
      throw new Error('Serwer nie zwrócił raportu. Spróbuj ponownie za chwilę.');
    }
    // To HTML naszego szablonu, nie surowa strona badanego sklepu.
    // Jinja po stronie Pythona escapuje wstawiane dane. Nie dodawaj tam filtra safe.
    result.innerHTML = await response.text();
    result.focus();
  } catch (problem) {
    errorMessage.textContent = problem.message;
    if (problem instanceof TypeError) {
      errorMessage.textContent = 'Utracono połączenie z serwerem. Analiza może jeszcze trwać.';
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

async function summarizeReport(event) {
  // Przycisk jest częścią raportu wstawianego po zakończeniu skanu.
  const trigger = event.target.closest('[data-summary-id]');
  if (!trigger || trigger.disabled) return;
  const output = result.querySelector('#ai-summary-output');
  trigger.disabled = true;
  output.textContent = 'Tworzenie podsumowania…';
  try {
    const response = await fetch('/summary', {
      method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-CSRF-Token': token},
      body: JSON.stringify({report_id: trigger.dataset.summaryId})
    });
    const contentType = (response.headers.get('Content-Type') || '').split(';')[0];
    if (!response.ok || contentType !== 'text/html') {
      const error = contentType === 'application/json' ? await response.json() : {};
      throw new Error(error.error || 'Podsumowanie AI jest niedostępne.');
    }
    // Odpowiedź jest szablonem Flask wypełnionym faktami z raportu.
    output.innerHTML = await response.text();
    trigger.hidden = true;
  } catch (problem) {
    output.textContent = problem instanceof TypeError
      ? 'Nie udało się połączyć z serwerem. Spróbuj ponownie.'
      : problem.message;
    trigger.disabled = false;
  }
}

form.addEventListener('submit', analyzeShop);
result.addEventListener('click', summarizeReport);
