//! **The migrations' time capsule** — a frozen copy of every entity as it stood at the freeze
//! (teleddns 0.4.10, relativelylight 0.6.0). `m0001_init` builds every table from these, and so does
//! each later step that creates or rebuilds a table from an entity (`m0002`, `m0005`, `m0009`,
//! `m0010`), so no step's output moves when `crate::model` or the library's entities change. This is
//! the "time capsule" SeaORM's entity-first docs describe for an initial migration.
//!
//! **Never edit this file** — not to add a column, not to fix a type, not to follow a rename. A schema
//! change is a *new* migration step; this file is history, like every shipped step. A future step
//! that wants an entity's shape must not reach in here either: freeze that step's own copy beside it,
//! or the step changes the day someone edits this one.
//!
//! Each entity keeps exactly what `Schema::create_table_from_entity` reads: the table name, the
//! columns in order with their types and attributes, and the `belongs_to` relations (which become
//! the foreign keys, `ON DELETE` included). Behaviour — row hooks, serde, helper methods — is left
//! behind: a migration never loads or saves a row through these. A relation points at a frozen
//! sibling (the grant tables at `auth::group`), never at a live entity.
//!
//! What was frozen is everything the steps used to read live: `crate::model::*` (including the
//! `rr_entity!` macro, copied below as `rr!`) and the tables relativelylight 0.6's
//! `auth::table_create_statements` reported (its `auth_*` entities, under `auth`).

// Frozen copies are built for their DDL only; their generated `Model` fields are never read.
#![allow(dead_code)]

/// relativelylight 0.6.0's auth tables, as `auth::table_create_statements` built them.
pub mod auth {
    pub mod user {
        use sea_orm::entity::prelude::*;

        #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
        #[sea_orm(table_name = "auth_user")]
        pub struct Model {
            #[sea_orm(primary_key)]
            pub id: i32,
            #[sea_orm(unique)]
            pub username: String,
            pub password_hash: String,
            pub is_active: bool,
            pub totp_secret: Option<String>,
            pub totp_pending: Option<String>,
            pub totp_last_step: Option<i64>,
            pub sso_provider: Option<String>,
            #[sea_orm(unique)]
            pub passkey_handle: Option<String>,
            pub password_changed_at: Option<i64>,
            #[sea_orm(default_value = false)]
            pub must_change_password: bool,
            pub created_at: i64,
            pub updated_at: i64,
            pub last_login_at: Option<i64>,
        }

        #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
        pub enum Relation {}

        impl ActiveModelBehavior for ActiveModel {}
    }

    pub mod group {
        use sea_orm::entity::prelude::*;

        #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
        #[sea_orm(table_name = "auth_group")]
        pub struct Model {
            #[sea_orm(primary_key)]
            pub id: i32,
            #[sea_orm(unique)]
            pub name: String,
            pub created_at: i64,
            pub updated_at: i64,
        }

        #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
        pub enum Relation {}

        impl ActiveModelBehavior for ActiveModel {}
    }

    pub mod user_group {
        use sea_orm::entity::prelude::*;

        #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
        #[sea_orm(table_name = "auth_user_group")]
        pub struct Model {
            #[sea_orm(primary_key, auto_increment = false)]
            pub user_id: i32,
            #[sea_orm(primary_key, auto_increment = false)]
            pub group_id: i32,
        }

        #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
        pub enum Relation {
            #[sea_orm(
                belongs_to = "super::user::Entity",
                from = "Column::UserId",
                to = "super::user::Column::Id",
                on_delete = "Cascade"
            )]
            User,
            #[sea_orm(
                belongs_to = "super::group::Entity",
                from = "Column::GroupId",
                to = "super::group::Column::Id",
                on_delete = "Cascade"
            )]
            Group,
        }

        impl ActiveModelBehavior for ActiveModel {}
    }

    pub mod session {
        use sea_orm::entity::prelude::*;

        #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
        #[sea_orm(table_name = "auth_session")]
        pub struct Model {
            #[sea_orm(primary_key, auto_increment = false)]
            pub id: String,
            pub user_id: i32,
            pub expires_at: i64,
            pub last_seen_at: i64,
            pub awaiting_totp: bool,
            #[sea_orm(default_value = "")]
            pub method: String,
            pub passkey_class: Option<String>,
            pub reauth_until: Option<i64>,
        }

        #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
        pub enum Relation {
            #[sea_orm(
                belongs_to = "super::user::Entity",
                from = "Column::UserId",
                to = "super::user::Column::Id",
                on_delete = "Cascade"
            )]
            User,
        }

        impl ActiveModelBehavior for ActiveModel {}
    }

    pub mod username_lockout {
        use sea_orm::entity::prelude::*;

        #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
        #[sea_orm(table_name = "auth_username_lockout")]
        pub struct Model {
            #[sea_orm(primary_key, auto_increment = false)]
            pub username: String,
            pub failures: i32,
            pub last_failure_at: i64,
        }

        #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
        pub enum Relation {}

        impl ActiveModelBehavior for ActiveModel {}
    }

    pub mod ip_lockout {
        use sea_orm::entity::prelude::*;

        #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
        #[sea_orm(table_name = "auth_ip_lockout")]
        pub struct Model {
            #[sea_orm(primary_key, auto_increment = false)]
            pub ip: String,
            pub failures: i32,
            pub last_failure_at: i64,
        }

        #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
        pub enum Relation {}

        impl ActiveModelBehavior for ActiveModel {}
    }

    pub mod totp_recovery {
        use sea_orm::entity::prelude::*;

        #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
        #[sea_orm(table_name = "auth_totp_recovery")]
        pub struct Model {
            #[sea_orm(primary_key)]
            pub id: i32,
            pub user_id: i32,
            pub code_hash: String,
            pub created_at: i64,
            pub used_at: Option<i64>,
        }

        #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
        pub enum Relation {
            #[sea_orm(
                belongs_to = "super::user::Entity",
                from = "Column::UserId",
                to = "super::user::Column::Id",
                on_delete = "Cascade"
            )]
            User,
        }

        impl ActiveModelBehavior for ActiveModel {}
    }

    pub mod api_key {
        use sea_orm::entity::prelude::*;

        #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
        #[sea_orm(table_name = "auth_api_key")]
        pub struct Model {
            #[sea_orm(primary_key)]
            pub id: i32,
            pub user_id: i32,
            pub name: String,
            #[sea_orm(unique)]
            pub hashed_key: String,
            pub prefix: String,
            pub created_at: i64,
            pub expires_at: Option<i64>,
            pub last_used_at: Option<i64>,
            pub disabled: bool,
        }

        #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
        pub enum Relation {
            #[sea_orm(
                belongs_to = "super::user::Entity",
                from = "Column::UserId",
                to = "super::user::Column::Id",
                on_delete = "Cascade"
            )]
            User,
        }

        impl ActiveModelBehavior for ActiveModel {}
    }

    pub mod passkey {
        use sea_orm::entity::prelude::*;

        #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
        #[sea_orm(table_name = "auth_passkey")]
        pub struct Model {
            #[sea_orm(primary_key)]
            pub id: i32,
            pub user_id: i32,
            pub name: String,
            #[sea_orm(unique)]
            pub credential_id: String,
            #[sea_orm(column_type = "Text")]
            pub credential: String,
            pub class: String,
            pub aaguid: Option<String>,
            pub backup_eligible: bool,
            pub backup_state: bool,
            pub created_at: i64,
            pub last_used_at: Option<i64>,
        }

        #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
        pub enum Relation {
            #[sea_orm(
                belongs_to = "super::user::Entity",
                from = "Column::UserId",
                to = "super::user::Column::Id",
                on_delete = "Cascade"
            )]
            User,
        }

        impl ActiveModelBehavior for ActiveModel {}
    }

    pub mod webauthn_challenge {
        use sea_orm::entity::prelude::*;

        #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
        #[sea_orm(table_name = "auth_webauthn_challenge")]
        pub struct Model {
            #[sea_orm(primary_key, auto_increment = false)]
            pub id: String,
            pub purpose: String,
            pub user_id: Option<i32>,
            #[sea_orm(column_type = "Text")]
            pub state: String,
            pub expires_at: i64,
        }

        #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
        pub enum Relation {
            #[sea_orm(
                belongs_to = "super::user::Entity",
                from = "Column::UserId",
                to = "super::user::Column::Id",
                on_delete = "Cascade"
            )]
            User,
        }

        impl ActiveModelBehavior for ActiveModel {}
    }
}

pub mod zone {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "zone")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        #[sea_orm(unique)]
        pub origin: String,
        pub mname: String,
        pub rname: String,
        pub serial: i64,
        pub refresh: i32,
        pub retry: i32,
        pub expire: i32,
        pub minimum: i32,
        pub ttl: i32,
        #[sea_orm(column_type = "Text", nullable)]
        pub template: Option<String>,
        pub created_at: i64,
        pub updated_at: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// The frozen `rr_entity!`: the columns every record table shared, plus its rdata, plus the
/// cascading `belongs_to zone`.
macro_rules! rr {
    ($modname:ident, $table:literal, { $( $field:ident : $ty:ty ),* $(,)? }) => {
        pub mod $modname {
            use sea_orm::entity::prelude::*;

            #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
            #[sea_orm(table_name = $table)]
            pub struct Model {
                #[sea_orm(primary_key)]
                pub id: i32,
                pub zone_id: i32,
                pub label: String,
                pub ttl: i32,
                $( pub $field : $ty, )*
                pub created_at: i64,
                pub updated_at: i64,
            }

            #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
            pub enum Relation {
                #[sea_orm(
                    belongs_to = "super::super::zone::Entity",
                    from = "Column::ZoneId",
                    to = "super::super::zone::Column::Id",
                    on_delete = "Cascade"
                )]
                Zone,
            }

            impl ActiveModelBehavior for ActiveModel {}
        }
    };
}

pub mod rr {
    rr!(a, "rr_a", { value: String });
    rr!(aaaa, "rr_aaaa", { value: String });
    rr!(ns, "rr_ns", { value: String });
    rr!(ptr, "rr_ptr", { value: String });
    rr!(cname, "rr_cname", { value: String });
    rr!(txt, "rr_txt", { value: String });
    rr!(mx, "rr_mx", { priority: i32, value: String });
    rr!(srv, "rr_srv", { priority: i32, weight: i32, port: i32, value: String });
    rr!(caa, "rr_caa", { flag: i32, tag: String, value: String });
    rr!(sshfp, "rr_sshfp", { algorithm: i32, hash_type: i32, fingerprint: String });
    rr!(tlsa, "rr_tlsa", { cert_usage: i32, selector: i32, matching_type: i32, cert_data: String });
    rr!(dnskey, "rr_dnskey", { flags: i32, protocol: i32, algorithm: i32, public_key: String });
    rr!(ds, "rr_ds", { key_tag: i32, algorithm: i32, digest_type: i32, digest: String });
    rr!(naptr, "rr_naptr", { order: i32, preference: i32, flags: String, service: String, regexp: String, replacement: String });
}

pub mod zone_role {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "zone_role")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        pub group_id: i32,
        pub zone_id: i32,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {
        #[sea_orm(
            belongs_to = "super::auth::group::Entity",
            from = "Column::GroupId",
            to = "super::auth::group::Column::Id",
            on_delete = "Cascade"
        )]
        Group,
        #[sea_orm(
            belongs_to = "super::zone::Entity",
            from = "Column::ZoneId",
            to = "super::zone::Column::Id",
            on_delete = "Cascade"
        )]
        Zone,
    }

    impl ActiveModelBehavior for ActiveModel {}
}

pub mod rr_role {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "rr_role")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        pub group_id: i32,
        pub zone_id: i32,
        pub label: String,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {
        #[sea_orm(
            belongs_to = "super::auth::group::Entity",
            from = "Column::GroupId",
            to = "super::auth::group::Column::Id",
            on_delete = "Cascade"
        )]
        Group,
        #[sea_orm(
            belongs_to = "super::zone::Entity",
            from = "Column::ZoneId",
            to = "super::zone::Column::Id",
            on_delete = "Cascade"
        )]
        Zone,
    }

    impl ActiveModelBehavior for ActiveModel {}
}

pub mod sync_task {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "sync_task")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        pub origin: String,
        pub kind: String,
        pub state: String,
        pub attempts: i32,
        pub available_at: i64,
        pub created_at: i64,
        pub updated_at: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub mod idempotency {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "api_idempotency")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub key: String,
        pub user_id: i32,
        pub request_hash: String,
        pub status: i32,
        #[sea_orm(column_type = "Text")]
        pub response_body: String,
        pub created_at: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub mod audit {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "audit")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        pub ts: i64,
        pub source: String,
        pub operation: String,
        pub target: String,
        pub actor_user_id: Option<i32>,
        pub actor_username: String,
        pub auth_type: String,
        pub client_ip: String,
        #[sea_orm(column_type = "Text", nullable)]
        pub before: Option<String>,
        #[sea_orm(column_type = "Text", nullable)]
        pub after: Option<String>,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}
