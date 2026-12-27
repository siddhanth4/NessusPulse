const sseClients = new Set();

export function registerSseClient(req, res, initialPayload) {
  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache, no-transform");
  res.setHeader("Connection", "keep-alive");
  res.flushHeaders?.();
  res.write(`event: state:init\ndata: ${JSON.stringify(initialPayload)}\n\n`);

  sseClients.add(res);

  const keepAlive = setInterval(() => {
    try {
      res.write(": ping\n\n");
    } catch {
      clearInterval(keepAlive);
      sseClients.delete(res);
    }
  }, 20000);

  req.on("close", () => {
    clearInterval(keepAlive);
    sseClients.delete(res);
  });
}

export function broadcast(eventName, payload) {
  const message = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const res of sseClients) {
    try {
      res.write(message);
    } catch {
      sseClients.delete(res);
    }
  }
}

export function getConnectedClientCount() {
  return sseClients.size;
}

export function closeAllSseClients() {
  for (const client of sseClients) {
    try {
      client.end();
    } catch {
      // Ignore socket shutdown errors
    }
  }
  sseClients.clear();
}
