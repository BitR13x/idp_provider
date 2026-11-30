import "reflect-metadata";
import { config } from "../config";
import { createDataSource } from "../adapters/typeorm/datasource";

export const AppDataSource = createDataSource(config.database);
