import React from "react";
import { createRoot } from "react-dom/client";
import "./styles/tokens.css";
import "./styles/fonts";
import "./styles/global.css";
import { Workbench } from "./workbench/Workbench";

const rootEl = document.getElementById("root");
if (!rootEl) {
  throw new Error("Root container #root not found");
}

createRoot(rootEl).render(
  <React.StrictMode>
    <Workbench />
  </React.StrictMode>,
);
