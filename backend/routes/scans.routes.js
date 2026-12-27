import { Router } from "express";
import { requireSameOrigin } from "../middleware/auth.js";
import { applyScanIngest, deleteScanById } from "../store/sessionStore.js";

const router = Router();

router.post("/scans/import", requireSameOrigin, (req, res) => {
  if (!req.body || typeof req.body !== "object") {
    res.status(400).json({ error: "Invalid import payload." });
    return;
  }
  const result = applyScanIngest(req.body, "paste-import");
  if (result.added === 0 && result.updated === 0) {
    res.status(400).json({ error: "No valid findings could be parsed from the import." });
    return;
  }
  res.json({ ok: true, ...result });
});

router.delete("/scans/:id", requireSameOrigin, (req, res) => {
  const ok = deleteScanById(req.params.id);
  if (!ok) {
    res.status(404).json({ error: "Scan not found." });
    return;
  }
  res.json({ ok: true });
});

export default router;
