import type { NextFunction, Request, Response } from "express";

export function buildContentSecurityPolicy(isDevelopment = process.env["NODE_ENV"] === "development"): string {
  return [
    "default-src 'self'",
    `script-src 'self'${isDevelopment ? " 'unsafe-inline'" : ""} https://plausible.io`,
    "connect-src 'self' https://testnet-idx.algonode.cloud https://mainnet-idx.algonode.cloud https://testnet-idx.4160.nodely.dev https://mainnet-idx.4160.nodely.dev https://testnet-api.4160.nodely.dev https://mainnet-api.algonode.cloud https://plausible.io",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com data:",
    "img-src 'self' data: blob: https:",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ].join("; ");
}

export function applySecurityHeaders(
  _req: Request,
  res: Response,
  next: NextFunction,
): void {
  res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Content-Security-Policy", buildContentSecurityPolicy());
  next();
}

export const SECURITY_HEADERS = {
  strictTransportSecurity: "max-age=31536000; includeSubDomains",
  contentTypeOptions: "nosniff",
  frameOptions: "DENY",
  referrerPolicy: "strict-origin-when-cross-origin",
} as const;
