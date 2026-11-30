import { Entity, PrimaryColumn, Column, ManyToOne, BaseEntity } from "typeorm";
import { User } from "./User";
import { Client } from "./Client";

@Entity()
export class AuthCode extends BaseEntity {
    @PrimaryColumn()
    code!: string;

    @ManyToOne(() => User, { onDelete: "CASCADE" })
    user!: User;

    @ManyToOne(() => Client, { onDelete: "CASCADE" })
    client!: Client;

    @Column({ default: "" })
    redirect_uri!: string;

    @Column("simple-array", { nullable: true })
    scope!: string[];

    @Column({ type: "varchar", nullable: true })
    nonce?: string | null;

    @Column({ type: "varchar", nullable: true })
    code_challenge?: string | null;

    @Column({ type: "varchar", nullable: true })
    code_challenge_method?: string | null;

    @Column()
    expiresAt!: Date;
}
