(() => {
  const form = document.querySelector('#assistant-form');
  if (!form) return;

  const input = document.querySelector('#chat-input');
  const messages = document.querySelector('#chat-messages');
  const loading = document.querySelector('#assistant-loading');
  const sendButton = document.querySelector('#send-message');
  const clearButton = document.querySelector('#clear-chat');
  const scanSelect = document.querySelector('#scan-context');
  const headerTitle = document.querySelector('.assistant-chat-head h2');
  const chatList = document.querySelector('.assistant-chat-list');
  let activeRequest = false;
  const createRequestId = () => (window.crypto && window.crypto.randomUUID)
    ? window.crypto.randomUUID()
    : 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (char) => {
      const random = Math.floor(Math.random() * 16);
      return (char === 'x' ? random : ((random & 0x3) | 0x8)).toString(16);
    });

  const scrollToBottom = () => { messages.scrollTop = messages.scrollHeight; };
  const addBubble = (role, text, label, error = false) => {
    const article = document.createElement('article');
    article.className = `chat-message chat-${role}${error ? ' chat-error' : ''}`;
    const avatar = document.createElement('span');
    avatar.className = 'chat-avatar';
    avatar.textContent = role === 'user' ? 'You' : '✳';
    const bubble = document.createElement('div');
    bubble.className = 'chat-bubble';
    const heading = document.createElement('small');
    heading.textContent = label;
    const paragraph = document.createElement('p');
    paragraph.textContent = text;
    bubble.append(heading, paragraph);
    article.append(avatar, bubble);
    messages.insertBefore(article, loading);
    scrollToBottom();
    return article;
  };
  const showError = (message, title, retryable, retry, retryAfterSeconds = 0) => {
    const article = addBubble('assistant', message, title || 'Assistant unavailable', true);
    if (retryable && retry) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'assistant-retry';
      button.textContent = 'Retry response';
      let remaining = Math.max(0, Number(retryAfterSeconds) || 0);
      const updateRetry = () => {
        button.disabled = remaining > 0;
        button.textContent = remaining > 0 ? `Retry in ${Math.ceil(remaining)}s` : 'Retry response';
      };
      updateRetry();
      const retryTimer = remaining > 0 ? window.setInterval(() => {
        remaining -= 1;
        updateRetry();
        if (remaining <= 0) window.clearInterval(retryTimer);
      }, 1000) : null;
      button.addEventListener('click', () => {
        if (retryTimer) window.clearInterval(retryTimer);
        button.disabled = true;
        button.textContent = 'Retrying…';
        retry(button);
      }, { once: true });
      article.querySelector('.chat-bubble').append(button);
    }
    return article;
  };

  const autosize = () => {
    input.style.height = 'auto';
    input.style.height = `${Math.min(input.scrollHeight, 150)}px`;
  };
  const activateConversation = (payload, message) => {
    if (!form.dataset.conversationId) {
      form.dataset.conversationId = String(payload.conversation_id);
      form.dataset.clearUrl = `/assistant/conversations/${payload.conversation_id}/clear`;
      clearButton.disabled = false;
      headerTitle.textContent = message.slice(0, 80);
      const link = document.createElement('a');
      link.className = 'assistant-chat-link active';
      link.href = `/assistant?conversation_id=${payload.conversation_id}`;
      const icon = document.createElement('span');
      icon.textContent = '◷';
      const title = document.createElement('span');
      title.textContent = message.slice(0, 80);
      link.append(icon, title);
      chatList.prepend(link);
      const empty = chatList.querySelector('.assistant-history-empty');
      if (empty) empty.remove();
    }
    const url = new URL(window.location.href);
    url.searchParams.set('conversation_id', String(payload.conversation_id));
    window.history.replaceState({}, '', url);
  };
  input.addEventListener('input', autosize);
  input.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault();
      form.requestSubmit();
    }
  });

  document.querySelectorAll('[data-suggestion]').forEach((button) => {
    button.addEventListener('click', () => {
      input.value = button.dataset.suggestion || '';
      autosize();
      input.focus();
    });
  });

  const sendMessage = async (message, { retry = false, userBubble = null, scanId = scanSelect.value,
    requestId = null, previousAnswerBubble = null } = {}) => {
    if (!message || activeRequest) return;
    const stableRequestId = requestId || createRequestId();
    activeRequest = true;
    sendButton.disabled = true;
    clearButton.disabled = true;
    loading.hidden = false;
    const waitingLabel = loading.querySelector('small');
    const startedAt = Date.now();
    const updateWait = () => {
      const seconds = Math.floor((Date.now() - startedAt) / 1000);
      waitingLabel.textContent = seconds < 15
        ? `Generating with Gemini… ${seconds}s`
        : `Still waiting for Gemini… ${seconds}s`;
    };
    updateWait();
    const waitTimer = window.setInterval(updateWait, 1000);
    const welcome = document.querySelector('#assistant-welcome');
    if (welcome) welcome.remove();
    if (!retry) {
      userBubble = addBubble('user', message, 'You');
      input.value = '';
      autosize();
    }
    scrollToBottom();

    let answerBubble = null;
    try {
      const response = await fetch(form.dataset.chatUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Accept': 'application/x-ndjson', 'X-CSRF-Token': form.dataset.csrf },
        body: JSON.stringify({
          message,
          conversation_id: form.dataset.conversationId || null,
          scan_id: scanId || null,
          request_id: stableRequestId,
        }),
      });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        input.value = message;
        autosize();
        showError(payload.error || 'Gemini could not complete that request.', payload.title,
          Boolean(payload.retryable), () => sendMessage(message, { retry: true, userBubble, scanId, requestId: stableRequestId }),
          payload.retry_after_seconds);
        return;
      }
      if (!response.body) throw new Error('Streaming response is not supported by this browser');
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      let completion = null;
      let streamError = null;
      let answerText = null;
      const scanLabel = scanId ? ` · Scan #${scanId}` : '';
      while (true) {
        const { value, done } = await reader.read();
        buffer += decoder.decode(value || new Uint8Array(), { stream: !done });
        const lines = buffer.split('\n');
        buffer = lines.pop() || '';
        for (const line of lines) {
          if (!line.trim()) continue;
          const event = JSON.parse(line);
          if (event.type === 'token') {
            if (!answerBubble) {
              loading.hidden = true;
              if (event.replayed && previousAnswerBubble) {
                answerBubble = previousAnswerBubble;
                answerBubble.classList.remove('chat-incomplete');
                answerBubble.querySelector('.chat-bubble small').textContent = `WebSecure AI${scanLabel}`;
              } else {
                answerBubble = addBubble('assistant', '', `WebSecure AI${scanLabel}`);
              }
              answerText = answerBubble.querySelector('.chat-bubble p');
            }
            if (event.replayed) answerText.textContent = event.text || '';
            else answerText.textContent += event.text || '';
            scrollToBottom();
          } else if (event.type === 'done') {
            completion = event;
          } else if (event.type === 'error') {
            streamError = event;
          }
        }
        if (done) break;
      }
      if (buffer.trim()) {
        const event = JSON.parse(buffer);
        if (event.type === 'done') completion = event;
        if (event.type === 'error') streamError = event;
      }
      if (streamError) {
        input.value = message;
        autosize();
        if (answerBubble && streamError.partial) {
          answerBubble.classList.add('chat-incomplete');
          answerBubble.querySelector('.chat-bubble small').textContent = 'Partial response · not saved';
        }
        showError(streamError.error || 'Gemini could not complete that request.', streamError.title,
          Boolean(streamError.retryable || streamError.partial),
          () => sendMessage(message, { retry: true, userBubble, scanId, requestId: stableRequestId,
            previousAnswerBubble: answerBubble }),
          streamError.retry_after_seconds);
        return;
      }
      if (!completion) throw new Error('Gemini ended without completing the response');
      activateConversation(completion, message);
      if (input.value.trim() === message) {
        input.value = '';
        autosize();
      }
    } catch (_error) {
      input.value = message;
      autosize();
      if (answerBubble) {
        answerBubble.classList.add('chat-incomplete');
        answerBubble.querySelector('.chat-bubble small').textContent = 'Partial response · not saved';
      }
      showError(answerBubble
        ? 'The stream ended before Gemini completed its answer. The partial text above was not saved.'
        : 'The browser could not reach the Flask server. Check the local app and retry.',
      'Connection interrupted', true,
      () => sendMessage(message, { retry: true, userBubble, scanId, requestId: stableRequestId,
        previousAnswerBubble: answerBubble }));
    } finally {
      window.clearInterval(waitTimer);
      loading.hidden = true;
      sendButton.disabled = false;
      activeRequest = false;
      clearButton.disabled = !form.dataset.conversationId;
      input.focus();
      scrollToBottom();
    }
  };

  form.addEventListener('submit', (event) => {
    event.preventDefault();
    sendMessage(input.value.trim());
  });

  clearButton.addEventListener('click', async () => {
    if (!form.dataset.clearUrl || clearButton.disabled) return;
    clearButton.disabled = true;
    try {
      const response = await fetch(form.dataset.clearUrl, {
        method: 'POST',
        headers: { 'Accept': 'application/json', 'X-CSRF-Token': form.dataset.csrf },
      });
      if (!response.ok) throw new Error('Could not clear conversation');
      messages.querySelectorAll('.chat-message').forEach((message) => message.remove());
      headerTitle.textContent = 'New conversation';
      const empty = document.createElement('div');
      empty.className = 'assistant-welcome';
      empty.innerHTML = '<div class="assistant-welcome-mark">✳</div><h2>How can I help?</h2><p>Ask about security concepts, secure coding, Python, Flask or your completed scan results.</p>';
      messages.insertBefore(empty, loading);
    } catch (_error) {
      addBubble('assistant', 'The conversation could not be cleared. Please retry.', 'Clear failed', true);
    } finally {
      clearButton.disabled = false;
    }
  });

  scrollToBottom();
})();
