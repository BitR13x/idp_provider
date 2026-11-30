import { createIdpApp } from "./app";
import { logger } from "./utils/logger";

export { createIdpApp } from "./app";
export type { CreateIdpAppOptions, IdpContainer } from "./app";

export async function bootstrap() {
    try {
        const { app, container } = await createIdpApp();
        app.listen({
            port: container.config.port,
            hostname: container.config.host,
        });
        logger.info(
            `IDP running at http://${app.server?.hostname}:${app.server?.port}`
        );
        return { app, container };
    } catch (error) {
        logger.error("Failed to start server", error);
        process.exit(1);
    }
}

if (import.meta.main) {
    bootstrap();
}
