import "../app/globals.css";
import "./zod-csp";

import { createRoot } from "react-dom/client";

import { NotFoundError } from "@/lib/navigation.vite";

import { App } from "./routes";

createRoot(document.getElementById("root")!, {
  // notFound() is how a page says its record is gone, not a fault to report.
  onCaughtError: (error) => {
    if (!(error instanceof NotFoundError)) console.error(error);
  },
}).render(<App />);
