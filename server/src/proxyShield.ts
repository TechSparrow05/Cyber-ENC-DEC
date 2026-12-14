import { Router, type Request, type Response } from 'express';
import { createProxyMiddleware, fixRequestBody } from 'http-proxy-middleware';
import { emitTelemetry, getClientIp } from './securityGuard.js';

export function getProxyShieldMode(): 'ACTIVE' | 'UNCONFIGURED' {
  return process.env.CLIENT_ORIGIN_URL?.trim() ? 'ACTIVE' : 'UNCONFIGURED';
}

export function createProxyShield(): Router {
  const router = Router();
  const targetOrigin = process.env.CLIENT_ORIGIN_URL?.trim() || '';
  const originSecret = process.env.GATEWAY_ORIGIN_SECRET?.trim() || '';

  if (!targetOrigin) {
    router.use((_req: Request, res: Response) => {
      res.status(503).json({
        error:
          'Client origin proxy not configured. Set CLIENT_ORIGIN_URL in server/.env.',
      });
    });
    return router;
  }

  const proxy = createProxyMiddleware<Request, Response>({
    target: targetOrigin,
    changeOrigin: true,
    proxyTimeout: 10_000,
    timeout: 10_000,
    pathRewrite: { '^/client-api': '' },
    on: {
      proxyReq: (proxyReq, req) => {
        proxyReq.setHeader('X-Cyber-Gateway', 'SEC_ARCH-v4.2');
        if (originSecret) {
          proxyReq.setHeader('X-Cyber-Gateway-Secret', originSecret);
        }
        fixRequestBody(proxyReq, req);
      },
      error: (_err, req, res) => {
        const ip = getClientIp(req);
        emitTelemetry(
          'WARN',
          'STAGE_05_PROXY_SHIELD',
          ip,
          `Upstream origin error on ${req.method} ${req.originalUrl}`,
          40,
          'NONE'
        );
        if ('headersSent' in res && !res.headersSent && 'status' in res) {
          res.status(502).json({
            error: 'Upstream client origin unavailable or timed out.',
          });
        }
      },
    },
  });

  router.use(proxy);
  return router;
}
