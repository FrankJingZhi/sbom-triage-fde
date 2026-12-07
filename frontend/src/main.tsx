import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { pdfjs } from 'react-pdf';
// Vite ?url 导入：开发与打包后 worker 均由 Vite 指纹化托管，无 CORS/404 问题
import pdfWorkerUrl from 'pdfjs-dist/build/pdf.worker.min.mjs?url';
import App from './App';
import './index.css';

pdfjs.GlobalWorkerOptions.workerSrc = pdfWorkerUrl;

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
