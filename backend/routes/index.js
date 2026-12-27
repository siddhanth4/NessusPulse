import { Router } from "express";
import stateRoutes from "./state.routes.js";
import bridgeRoutes from "./bridge.routes.js";
import scansRoutes from "./scans.routes.js";
import findingsRoutes from "./findings.routes.js";
import remediationRoutes from "./remediation.routes.js";

const apiRouter = Router();

apiRouter.use(stateRoutes);
apiRouter.use(bridgeRoutes);
apiRouter.use(scansRoutes);
apiRouter.use(findingsRoutes);
apiRouter.use(remediationRoutes);

export default apiRouter;
