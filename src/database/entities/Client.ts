import { Entity, PrimaryColumn, Column, BaseEntity } from "typeorm";

@Entity()
export class Client extends BaseEntity {
    @PrimaryColumn()
    id!: string;

    @Column({ type: "varchar", nullable: true })
    secret?: string | null;

    @Column({ default: false })
    is_public!: boolean;

    @Column("simple-array")
    redirect_uris!: string[];

    @Column("simple-array")
    allowed_scopes!: string[];

    @Column("simple-array", { nullable: true })
    grant_types?: string[];

    @Column({ type: "varchar", nullable: true })
    default_audience?: string | null;

    @Column()
    name!: string;
}
