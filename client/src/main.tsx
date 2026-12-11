import { createRoot } from "react-dom/client";
import App from "./App";
import "./index.css";

try {
  const root = document.getElementById("root");
  if (!root) throw new Error("Root element not found");
  
  createRoot(root).render(<App />);
} catch (error) {
  console.error("[Bootstrap Error]", error);
  const root = document.getElementById("root");
  if (root) {
    root.innerHTML = `<div style="display:flex;align-items:center;justify-content:center;height:100vh;background-color:#0a0a0f;color:white;font-family:system-ui;flex-direction:column;gap:1rem;padding:2rem;text-align:center"><h1 style="margin:0;font-size:1.5rem">Unable to Load</h1><p style="margin:0.5rem 0 0 0;color:#999">Please try refreshing or opening in a standard browser.</p></div>`;
  }
}
