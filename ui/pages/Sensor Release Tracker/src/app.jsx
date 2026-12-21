import React from "react";
import ReactDOM from "react-dom/client";
import SlSpinner from "@shoelace-style/shoelace/dist/react/spinner/index.js";
import { LoadError } from "./components/load-error";
import {
  useFalconApiContext,
  FalconApiContext,
} from "./contexts/falcon-api-context";
import { Home } from "./routes/home";

// Single-view page: no router needed. Home renders for any path, including
// the nav link's /sensor-release-tracker.
function App() {
  const { falcon, status, connect } = useFalconApiContext();

  if (status === "connecting") {
    return (
      <div style={{ display: "flex", justifyContent: "center", alignItems: "center", minHeight: "100vh" }}>
        <SlSpinner style={{ fontSize: "2.5rem" }} />
      </div>
    );
  }

  // Never fall back to sample data here: inside the console it could pass as live.
  if (status === "failed") {
    return (
      <LoadError
        title="Couldn't connect to the Falcon console"
        message="The console didn't respond, so no sensor data was loaded."
        onRetry={connect}
      />
    );
  }

  return (
    <React.StrictMode>
      <FalconApiContext.Provider value={{ falcon, isPreview: status === "preview" }}>
        <Home />
      </FalconApiContext.Provider>
    </React.StrictMode>
  );
}

const domContainer = document.querySelector("#app");
const root = ReactDOM.createRoot(domContainer);
root.render(<App />);
