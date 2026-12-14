import type { MouseEvent } from 'react';

const HEX_CHARS = '0123456789ABCDEF#_';

export function scrambleElement(el: HTMLElement | null) {
  if (!el) return;
  const finalText = el.getAttribute('data-text') || el.textContent || '';
  if (!finalText) return;

  let frame = 0;
  const totalFrames = 14;
  const interval = window.setInterval(() => {
    frame++;
    const progress = frame / totalFrames;
    const revealedCount = Math.floor(progress * finalText.length);
    let out = '';
    for (let i = 0; i < finalText.length; i++) {
      if (finalText[i] === ' ') {
        out += ' ';
      } else if (i < revealedCount) {
        out += finalText[i];
      } else {
        out += HEX_CHARS[Math.floor(Math.random() * HEX_CHARS.length)];
      }
    }
    el.textContent = out;
    if (frame >= totalFrames) {
      window.clearInterval(interval);
      el.textContent = finalText;
    }
  }, 28);
}

export function handleSpotlightMove(e: MouseEvent<HTMLElement>) {
  const target = e.currentTarget;
  const rect = target.getBoundingClientRect();
  target.style.setProperty('--mx', `${e.clientX - rect.left}px`);
  target.style.setProperty('--my', `${e.clientY - rect.top}px`);
}
