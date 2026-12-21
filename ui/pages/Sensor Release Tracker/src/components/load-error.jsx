import React from "react";
import SlAlert from "@shoelace-style/shoelace/dist/react/alert/index.js";
import { IconWarning } from "./icons";

export function LoadError({ title, message, onRetry }) {
  return (
    <div className="max-w-xl mx-auto pt-8">
      <SlAlert variant="danger" open>
        <span slot="icon"><IconWarning size={18} /></span>
        <div>
          <strong className="block mb-1">{title}</strong>
          <span className="type-sm">{message}</span>
        </div>
      </SlAlert>
      <button
        onClick={onRetry}
        className="focusable interactive-primary rounded px-4 py-2 type-sm mt-4"
      >
        Try Again
      </button>
    </div>
  );
}
