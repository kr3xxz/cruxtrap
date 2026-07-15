import React from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import App from './App';
import { ToastProvider } from './components/Toast';
import './index.css';

window.onerror = function(msg, url, line, col, error) {
  console.error('GLOBAL ERROR:', msg, error?.stack);
  const el = document.createElement('div');
  el.style.cssText = 'position:fixed;bottom:0;left:0;right:0;background:#1a0000;color:#ff4444;padding:8px;font:12px monospace;z-index:99999;max-height:200px;overflow:auto;border-top:2px solid #ff0000';
  el.textContent = `ERROR: ${msg}\nSTACK: ${error?.stack || 'N/A'}`;
  document.body.appendChild(el);
  return true;
};

ReactDOM.createRoot(document.getElementById('root')!).render(
  <BrowserRouter>
    <ToastProvider>
      <App />
    </ToastProvider>
  </BrowserRouter>,
);
