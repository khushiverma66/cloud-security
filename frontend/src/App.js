import React, { useEffect, useState } from "react";

function App() {
  const [message, setMessage] = useState("Loading...");

  useEffect(() => {
    fetch("http://localhost:5001/cis-results")
      .then(res => res.text())
      .then(data => setMessage(data))
      .catch(err => setMessage("Error: " + err));
  }, []);

  return (
    <div style={{ textAlign: "center", marginTop: "50px" }}>
      <h1>Cloud Posture Scanner</h1>
      <p>{message}</p>
    </div>
  );
}

export default App;
