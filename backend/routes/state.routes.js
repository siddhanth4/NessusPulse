import { Router } from "express";
import { requireSameOrigin } from "../middleware/auth.js";
import { getConnectedClientCount, registerSseClient } from "../services/sse.js";
import {
  clearSampleFindings,
  getRecentBridgeEvents,
  getStore,
  restoreSampleSession,
  wipeSession
} from "../store/sessionStore.js";

const router = Router();

router.get("/stream", (req, res) => {
  registerSseClient(req, res, {
    ...getStore(),
    recentBridgeEvents: getRecentBridgeEvents()
  });
});

router.get("/state", (_req, res) => {
  res.json({
    ...getStore(),
    recentBridgeEvents: getRecentBridgeEvents(),
    connectedClients: getConnectedClientCount()
  });
});

router.post("/sample/clear", requireSameOrigin, (_req, res) => {
  clearSampleFindings();
  res.json({ ok: true });
});

router.post("/sample/restore", requireSameOrigin, (_req, res) => {
  restoreSampleSession();
  res.json({ ok: true });
});

router.post("/store/wipe", requireSameOrigin, (_req, res) => {
  wipeSession();
  res.json({ ok: true });
});

export default router;
