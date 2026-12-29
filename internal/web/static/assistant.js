(function () {
  const form = document.getElementById("incident-chat");
  if (!form) return;
  const output = form.querySelector('[role="log"]');
  const status = form.querySelector('[role="status"]');
  const input = form.elements.question;
  const history = [];
  let active;
  form.querySelectorAll("[data-prompt]").forEach(button => {
    button.addEventListener("click", () => { input.value = button.dataset.prompt; input.focus(); });
  });
  form.querySelector("[data-stop]").addEventListener("click", () => active?.abort());
  form.querySelector("[data-clear]").addEventListener("click", () => {
    active?.abort();
    history.length = 0;
    output.replaceChildren();
    input.value = "";
    status.textContent = "";
  });
  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (active || !input.value.trim()) return;
    active = new AbortController();
    const question = input.value.trim();
    const body = new URLSearchParams(new FormData(form));
    body.set("csrf_token", window.csrfToken);
    body.set("history", history.slice(-4).join("\n").slice(-5000));
    status.textContent = "Модель анализирует инцидент…";
    input.readOnly = true;
    try {
      const response = await fetch(form.action, {method: "POST", body, signal: active.signal, redirect: "error"});
      const text = await response.text();
      if (!response.ok) { status.textContent = text.slice(0, 250); return; }
      const turn = "Вы · " + question + "\n\nПомощник · " + text;
      history.push(turn);
      const paragraph = document.createElement("p");
      paragraph.textContent = turn;
      output.append(paragraph);
      input.value = "";
      status.textContent = "";
    } catch (error) {
      status.textContent = error.name === "AbortError" ? "" : "Не удалось получить ответ. Проверьте соединение и сессию.";
    } finally {
      input.readOnly = false;
      active = null;
    }
  });
})();
