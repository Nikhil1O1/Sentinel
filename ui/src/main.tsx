import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import "./index.css";

// Follow the OS theme unless ?theme=light|dark is given.
const forced = new URLSearchParams(location.search).get("theme");
const media = window.matchMedia("(prefers-color-scheme: dark)");
const apply = () => {
  const dark = forced ? forced === "dark" : media.matches;
  document.documentElement.classList.toggle("dark", dark);
  // Scrollbars and native inputs follow the theme too.
  document.documentElement.style.colorScheme = dark ? "dark" : "light";
};
apply();
media.addEventListener("change", apply);

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
