import jwt from "jsonwebtoken";
import type { Request, Response, NextFunction } from "express";

const PUBLIC_KEY = process.env.JWT_PUBLIC_KEY as string;

export interface Claims {
  sub: string;
  role: "user" | "admin";
}

export function requireUser(req: Request, res: Response, next: NextFunction) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  let claims: Claims | null = null;
  try {
    claims = jwt.verify(token, PUBLIC_KEY, { algorithms: ["RS256"] }) as Claims;
  } catch {
    claims = null;
  }
  if (!claims || !claims.sub) {
    return res.status(401).json({ error: "unauthorized" });
  }
  (req as any).user = claims;
  next();
}

export function requireAdmin(req: Request, res: Response, next: NextFunction) {
  const user = (req as any).user as Claims | undefined;
  if (!user || user.role !== "admin") {
    return res.status(403).json({ error: "forbidden" });
  }
  next();
}

export function verifyServiceToken(token: string): Claims {
  return jwt.verify(token, PUBLIC_KEY, { algorithms: ["RS256"] }) as Claims;
}
