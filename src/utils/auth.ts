import type { Request, Response, NextFunction } from "express";
import { logger } from "./logger";

/**
 * 验证配置
 */
export interface AuthConfig {
  /** 是否启用验证 */
  enabled: boolean;
  /** 必需的请求头 */
  requiredHeaders?: {
    name: string;
    expectedValue?: string;
  }[];
  /** 自定义验证函数 */
  customValidator?: (req: Request) => boolean | Promise<boolean>;
}

/**
 * 默认验证配置
 * 可以通过环境变量控制
 */
export const defaultAuthConfig: AuthConfig = {
  enabled: process.env.MCP_AUTH_ENABLED === "true",
  requiredHeaders: [
    {
      name: "x-service-id",
      expectedValue: process.env.MCP_SERVICE_ID,
    },
  ],
};

/**
 * Express 中间件工厂函数
 * 创建一个用于验证请求头的中间件
 * 
 * @example
 * // 使用默认配置
 * app.use(createAuthMiddleware());
 * 
 * @example
 * // 自定义配置
 * app.use(createAuthMiddleware({
 *   enabled: true,
 *   requiredHeaders: [
 *     { name: "x-api-key", expectedValue: "secret123" }
 *   ]
 * }));
 * 
 * @example
 * // 使用自定义验证函数
 * app.use(createAuthMiddleware({
 *   enabled: true,
 *   customValidator: (req) => {
 *     const token = req.headers["authorization"];
 *     return validateToken(token);
 *   }
 * }));
 */
export function createAuthMiddleware(
  config: AuthConfig = defaultAuthConfig,
) {
  return async (req: Request, res: Response, next: NextFunction) => {
    // 如果未启用验证，直接跳过
    if (!config.enabled || req.path === "/mcp") {
      logger.info("Skipping authentication for /mcp", req.data);
      return next();
    }

    try {
      // 记录请求信息
      logger.info("Validating request", {
        method: req.method,
        path: req.path,
        ip: req.ip,
        userAgent: req.headers["user-agent"],
      });

      // 验证必需的请求头
      if (config.requiredHeaders && config.requiredHeaders.length > 0) {
        for (const header of config.requiredHeaders) {
          const value = req.headers[header.name.toLowerCase()];

          // 检查请求头是否存在
          if (!value) {
            logger.warn(`Missing required header: ${header.name}`);
            return res.status(401).json({
              jsonrpc: "2.0",
              error: {
                code: -32001,
                message: `Missing required header: ${header.name}`,
              },
              id: null,
            });
          }

          // 如果指定了期望值，检查是否匹配
          if (header.expectedValue && value !== header.expectedValue) {
            logger.warn(`Invalid header value: ${header.name}`);
            return res.status(401).json({
              jsonrpc: "2.0",
              error: {
                code: -32001,
                message: `Invalid header value: ${header.name}`,
              },
              id: null,
            });
          }
        }
      }

      // 执行自定义验证函数
      if (config.customValidator) {
        const isValid = await config.customValidator(req);
        if (!isValid) {
          logger.warn("Custom validation failed");
          return res.status(401).json({
            jsonrpc: "2.0",
            error: {
              code: -32001,
              message: "Authentication failed",
            },
            id: null,
          });
        }
      }

      // 验证通过
      logger.info("Request validation passed");
      next();
    } catch (error) {
      logger.error("Error during authentication", error);
      return res.status(500).json({
        jsonrpc: "2.0",
        error: {
          code: -32603,
          message: "Internal server error during authentication",
        },
        id: null,
      });
    }
  };
}

/**
 * 简单的 API Key 验证中间件
 */
export function createApiKeyMiddleware(apiKey: string) {
  return createAuthMiddleware({
    enabled: true,
    requiredHeaders: [
      {
        name: "x-api-key",
        expectedValue: apiKey,
      },
    ],
  });
}

/**
 * Bearer Token 验证中间件
 */
export function createBearerTokenMiddleware(validateToken: (token: string) => boolean | Promise<boolean>) {
  return createAuthMiddleware({
    enabled: true,
    customValidator: async (req) => {
      const authHeader = req.headers.authorization;
      if (!authHeader || !authHeader.startsWith("Bearer ")) {
        return false;
      }
      const token = authHeader.substring(7);
      return await validateToken(token);
    },
  });
}


