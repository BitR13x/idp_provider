import "reflect-metadata";
import { DataSource } from "typeorm";
import type { IdpConfig } from "../../config";
import { User } from "../../database/entities/User";
import { Client } from "../../database/entities/Client";
import { AuthCode } from "../../database/entities/AuthCode";
import { RefreshToken } from "../../database/entities/RefreshToken";

const entities = [User, Client, AuthCode, RefreshToken];

export function createDataSource(dbConfig: IdpConfig["database"]): DataSource {
    if (dbConfig.type === "postgres") {
        if (dbConfig.url) {
            return new DataSource({
                type: "postgres",
                url: dbConfig.url,
                synchronize: dbConfig.synchronize,
                logging: dbConfig.logging,
                entities,
                migrations: [],
                subscribers: [],
            });
        }
        return new DataSource({
            type: "postgres",
            host: dbConfig.host,
            port: dbConfig.port,
            username: dbConfig.username,
            password: dbConfig.password,
            database: dbConfig.database,
            synchronize: dbConfig.synchronize,
            logging: dbConfig.logging,
            entities,
            migrations: [],
            subscribers: [],
        });
    }

    return new DataSource({
        type: "sqlite",
        database: dbConfig.type === "memory" ? ":memory:" : dbConfig.sqlitePath,
        synchronize: dbConfig.synchronize,
        logging: dbConfig.logging,
        entities,
        migrations: [],
        subscribers: [],
    });
}
