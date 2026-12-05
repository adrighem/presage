use std::ops::{Bound, RangeBounds};

use chrono::{DateTime, TimeZone, Utc};

use presage::{
    AvatarBytes,
    libsignal_service::{
        Profile,
        content::Metadata,
        prelude::{Content, ProfileKey, Uuid},
        protocol::{Aci, ServiceId},
        zkgroup::GroupMasterKeyBytes,
    },
    model::{contacts::Contact, groups::Group},
    proto::{Verified, verified},
    store::{ContentsStore, MessageIterationOrder, MessagesQueryParams, StickerPack, Thread},
};
use sqlx::{Row, query, query_as, query_scalar, types::Json};

use crate::{
    SqliteStore, SqliteStoreError,
    data::{SqlContact, SqlGroup, SqlMessage, SqlProfile, SqlStickerPack},
    error::SqlxErrorExt,
};

const UPSERT_GROUP_SQL: &str = r#"
    INSERT INTO groups (
        master_key, title, revision, invite_link_password, access_control,
        avatar, description, members, pending_members, requesting_members,
        disappearing_messages_timer
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(master_key) DO UPDATE SET
        title = excluded.title,
        revision = excluded.revision,
        invite_link_password = excluded.invite_link_password,
        access_control = excluded.access_control,
        avatar = excluded.avatar,
        description = excluded.description,
        members = excluded.members,
        pending_members = excluded.pending_members,
        requesting_members = excluded.requesting_members,
        disappearing_messages_timer = excluded.disappearing_messages_timer
"#;

impl SqliteStore {
    /// Prepare durable per-client message projection tracking.
    ///
    /// Messages which existed before a client first registers are treated as
    /// already projected. Messages saved afterwards remain pending until the
    /// client explicitly acknowledges them.
    pub async fn initialize_message_projection(
        &self,
        client: &str,
    ) -> Result<(), SqliteStoreError> {
        let mut transaction = self.db.begin().await?;
        query(
            "CREATE TABLE IF NOT EXISTS client_message_projection_state (\
             client TEXT PRIMARY KEY NOT NULL)",
        )
        .execute(&mut *transaction)
        .await?;
        query(
            "CREATE TABLE IF NOT EXISTS client_message_projection (\
             client TEXT NOT NULL, sender_service_id TEXT NOT NULL, \
             destination_service_id TEXT NOT NULL, ts INTEGER NOT NULL, \
             PRIMARY KEY (client, sender_service_id, destination_service_id, ts))",
        )
        .execute(&mut *transaction)
        .await?;

        let registered =
            query("INSERT OR IGNORE INTO client_message_projection_state(client) VALUES (?)")
                .bind(client)
                .execute(&mut *transaction)
                .await?
                .rows_affected()
                != 0;
        if registered {
            query(
                "INSERT OR IGNORE INTO client_message_projection(\
                 client, sender_service_id, destination_service_id, ts) \
                 SELECT ?, sender_service_id, destination_service_id, ts \
                 FROM thread_messages",
            )
            .bind(client)
            .execute(&mut *transaction)
            .await?;
        }
        transaction.commit().await?;
        Ok(())
    }

    /// Return messages saved by Presage which this client has not acknowledged.
    pub async fn unprojected_messages(
        &self,
        client: &str,
    ) -> Result<Vec<Content>, SqliteStoreError> {
        let rows = query(
            r#"SELECT
                m.ts,
                m.server_ts,
                m.sender_service_id,
                m.sender_device_id,
                m.destination_service_id,
                m.needs_receipt,
                m.unidentified_sender,
                m.content_body,
                m.was_plaintext,
                m.pni_verified
            FROM thread_messages m
            WHERE NOT EXISTS (
                SELECT 1 FROM client_message_projection p
                WHERE p.client = ?
                  AND p.sender_service_id = m.sender_service_id
                  AND p.destination_service_id = m.destination_service_id
                  AND p.ts = m.ts)
            ORDER BY coalesce(m.server_ts, m.ts), m.ts"#,
        )
        .bind(client)
        .fetch_all(&self.db)
        .await?;

        rows.into_iter()
            .map(|row| {
                SqlMessage {
                    ts: row.try_get("ts")?,
                    server_ts: row.try_get("server_ts")?,
                    sender_service_id: row.try_get("sender_service_id")?,
                    sender_device_id: row.try_get("sender_device_id")?,
                    destination_service_id: row.try_get("destination_service_id")?,
                    needs_receipt: row.try_get("needs_receipt")?,
                    unidentified_sender: row.try_get("unidentified_sender")?,
                    content_body: row.try_get("content_body")?,
                    was_plaintext: row.try_get("was_plaintext")?,
                    pni_verified: row.try_get("pni_verified")?,
                }
                .try_into()
            })
            .collect()
    }

    /// Mark one stored message as accepted by a client projection.
    pub async fn mark_message_projected(
        &self,
        client: &str,
        content: &Content,
    ) -> Result<(), SqliteStoreError> {
        let sender = content.metadata.sender.service_id_string();
        let destination = content.metadata.destination.service_id_string();
        let timestamp = content.metadata.client_timestamp.timestamp_millis();
        query(
            "INSERT OR IGNORE INTO client_message_projection(\
             client, sender_service_id, destination_service_id, ts) \
             VALUES (?, ?, ?, ?)",
        )
        .bind(client)
        .bind(sender)
        .bind(destination)
        .bind(timestamp)
        .execute(&self.db)
        .await?;
        Ok(())
    }
}

impl ContentsStore for SqliteStore {
    type ContentsStoreError = SqliteStoreError;

    type ContactsIter =
        Box<dyn Iterator<Item = Result<Contact, Self::ContentsStoreError>> + Send + Sync>;

    type GroupsIter = Box<
        dyn Iterator<Item = Result<(GroupMasterKeyBytes, Group), Self::ContentsStoreError>>
            + Send
            + Sync,
    >;

    type MessagesIter = Box<
        dyn DoubleEndedIterator<Item = Result<Content, Self::ContentsStoreError>> + Send + Sync,
    >;

    type StickerPacksIter =
        Box<dyn Iterator<Item = Result<StickerPack, Self::ContentsStoreError>> + Send + Sync>;

    async fn clear_profiles(&mut self) -> Result<(), Self::ContentsStoreError> {
        let mut transaction = self.begin_write().await.into_protocol_error()?;
        query!("DELETE FROM profiles")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM profile_keys")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM profile_avatars")
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await.into_protocol_error()?;
        Ok(())
    }

    async fn clear_contents(&mut self) -> Result<(), Self::ContentsStoreError> {
        let mut transaction = self.begin_write().await.into_protocol_error()?;
        query!("DELETE FROM thread_messages")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM threads")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM contacts")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM contacts_verification_state")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM groups")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM group_avatars")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM sticker_packs")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM blocked_contacts")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM blocked_groups")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM stories")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM hidden_story_contacts")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM hidden_story_groups")
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await.into_protocol_error()?;
        Ok(())
    }

    async fn clear_messages(&mut self) -> Result<(), Self::ContentsStoreError> {
        let mut transaction = self.begin_write().await.into_protocol_error()?;
        query!("DELETE FROM thread_messages")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM threads")
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await.into_protocol_error()?;
        Ok(())
    }

    async fn clear_thread(&mut self, thread: &Thread) -> Result<(), Self::ContentsStoreError> {
        let (group_master_key, recipient_id) = thread.unzip();
        query!(
            "DELETE FROM thread_messages WHERE thread_id = (
                SELECT id FROM threads WHERE group_master_key = ? OR recipient_id = ?)",
            group_master_key,
            recipient_id,
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn save_message(
        &self,
        thread: &Thread,
        Content { metadata, body }: Content,
    ) -> Result<(), Self::ContentsStoreError> {
        let mut tx = self.begin_write().await?;

        let thread_id = match thread {
            Thread::Contact(service_id) => {
                let uuid = service_id.raw_uuid();
                query_scalar!(
                    "INSERT INTO threads(recipient_id, group_master_key) VALUES (?1, NULL)
                    ON CONFLICT DO UPDATE SET recipient_id = ?1 RETURNING id",
                    uuid,
                )
                .fetch_one(&mut *tx)
                .await?
            }
            Thread::Group(master_key_bytes) => {
                let master_key_bytes = master_key_bytes.as_slice();
                query_scalar!(
                    "INSERT INTO threads(recipient_id, group_master_key) VALUES (NULL, ?1)
                    ON CONFLICT DO UPDATE SET group_master_key = ?1 RETURNING id",
                    master_key_bytes
                )
                .fetch_one(&mut *tx)
                .await?
            }
        };

        let Metadata {
            sender,
            destination,
            sender_device,
            client_timestamp: timestamp,
            needs_receipt,
            unidentified_sender,
            server_guid: _,
            was_plaintext,
            server_timestamp: _,
            pni_verified,
        } = metadata;

        let sender_device: u8 = sender_device.into();
        let sender_service_id = sender.service_id_string();
        let destination_service_id = destination.service_id_string();

        let proto_bytes = prost::Message::encode_to_vec(&body.into_proto());
        let timestamp = timestamp.timestamp_millis();

        query!(
            "INSERT OR REPLACE INTO thread_messages (
                ts,
                thread_id,
                sender_service_id,
                sender_device_id,
                destination_service_id,
                needs_receipt,
                unidentified_sender,
                content_body,
                was_plaintext,
                pni_verified
            )
            VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            timestamp,
            thread_id,
            sender_service_id,
            sender_device,
            destination_service_id,
            needs_receipt,
            unidentified_sender,
            proto_bytes,
            was_plaintext,
            pni_verified.as_ref().map(|p| p.service_id_string())
        )
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    async fn delete_message(
        &mut self,
        thread: &Thread,
        timestamp: u64,
    ) -> Result<bool, Self::ContentsStoreError> {
        let timestamp: i64 = timestamp
            .try_into()
            .map_err(|_| SqliteStoreError::InvalidFormat)?;
        let (group_master_key, recipient_id) = thread.unzip();
        let res = query!(
            "DELETE FROM thread_messages
            WHERE ts = ? AND thread_id = (
                SELECT id FROM threads WHERE group_master_key = ? OR recipient_id = ?)",
            timestamp,
            group_master_key,
            recipient_id,
        )
        .execute(&self.db)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn message(
        &self,
        thread: &Thread,
        timestamp: u64,
    ) -> Result<Option<Content>, Self::ContentsStoreError> {
        let timestamp: i64 = timestamp
            .try_into()
            .map_err(|_| SqliteStoreError::InvalidFormat)?;
        let (group_master_key, recipient_id) = thread.unzip();
        let message = query_as!(
            SqlMessage,
            r#"SELECT
                ts AS "ts: _",
                server_ts AS "server_ts: _",
                sender_service_id,
                sender_device_id AS "sender_device_id: _",
                destination_service_id,
                needs_receipt,
                unidentified_sender,
                content_body,
                was_plaintext,
                pni_verified
            FROM thread_messages
            WHERE ts = ? AND thread_id = (
                SELECT id FROM threads WHERE group_master_key = ? OR recipient_id = ?)"#,
            timestamp,
            group_master_key,
            recipient_id,
        )
        .fetch_optional(&self.db)
        .await?;
        message.map(|m| m.try_into()).transpose()
    }

    async fn messages<R: RangeBounds<u64>, P: Into<MessagesQueryParams<R>>>(
        &self,
        thread: &Thread,
        params: P,
    ) -> Result<Self::MessagesIter, Self::ContentsStoreError> {
        let params = params.into();
        let (group_master_key, recipient_id) = thread.unzip();

        let (start_incl, start_excl) = params.range.start_bound().into_sql_bound();
        let (end_incl, end_excl) = params.range.end_bound().into_sql_bound();

        let rows = match (params.limit, params.order) {
            (None, MessageIterationOrder::TimestampDescending) => {
                query_as!(
                    SqlMessage,
                    r#"SELECT
                ts AS "ts: _",
                server_ts AS "server_ts: _",
                sender_service_id,
                sender_device_id AS "sender_device_id: _",
                destination_service_id,
                needs_receipt,
                unidentified_sender,
                content_body,
                was_plaintext,
                pni_verified
            FROM thread_messages
            WHERE thread_id = (
                SELECT id FROM threads WHERE group_master_key = ? OR recipient_id = ?)
                AND coalesce(ts > ?, ts >= ?, true)
                AND coalesce(ts < ?, ts <= ?, true)
            ORDER BY ts DESC"#,
                    group_master_key,
                    recipient_id,
                    start_incl,
                    start_excl,
                    end_incl,
                    end_excl
                )
                .fetch_all(&self.db)
                .await?
            }
            (None, MessageIterationOrder::TimestampAscending) => {
                query_as!(
                    SqlMessage,
                    r#"SELECT
                ts AS "ts: _",
                server_ts AS "server_ts: _",
                sender_service_id,
                sender_device_id AS "sender_device_id: _",
                destination_service_id,
                needs_receipt,
                unidentified_sender,
                content_body,
                was_plaintext,
                pni_verified
            FROM thread_messages
            WHERE thread_id = (
                SELECT id FROM threads WHERE group_master_key = ? OR recipient_id = ?)
                AND coalesce(ts > ?, ts >= ?, true)
                AND coalesce(ts < ?, ts <= ?, true)
            ORDER BY ts DESC"#,
                    group_master_key,
                    recipient_id,
                    start_incl,
                    start_excl,
                    end_incl,
                    end_excl
                )
                .fetch_all(&self.db)
                .await?
            }
            (Some(limit), MessageIterationOrder::TimestampDescending) => {
                query_as!(
                    SqlMessage,
                    r#"SELECT
                ts AS "ts: _",
                server_ts AS "server_ts: _",
                sender_service_id,
                sender_device_id AS "sender_device_id: _",
                destination_service_id,
                needs_receipt,
                unidentified_sender,
                content_body,
                was_plaintext,
                pni_verified
            FROM thread_messages
            WHERE thread_id = (
                SELECT id FROM threads WHERE group_master_key = ? OR recipient_id = ?)
                AND coalesce(ts > ?, ts >= ?, true)
                AND coalesce(ts < ?, ts <= ?, true)
            ORDER BY ts DESC
            LIMIT ?"#,
                    group_master_key,
                    recipient_id,
                    start_incl,
                    start_excl,
                    end_incl,
                    end_excl,
                    limit as i64
                )
                .fetch_all(&self.db)
                .await?
            }
            (Some(limit), MessageIterationOrder::TimestampAscending) => {
                query_as!(
                    SqlMessage,
                    r#"SELECT
                ts AS "ts: _",
                server_ts AS "server_ts: _",
                sender_service_id,
                sender_device_id AS "sender_device_id: _",
                destination_service_id,
                needs_receipt,
                unidentified_sender,
                content_body,
                was_plaintext,
                pni_verified
            FROM thread_messages
            WHERE thread_id = (
                SELECT id FROM threads WHERE group_master_key = ? OR recipient_id = ?)
                AND coalesce(ts > ?, ts >= ?, true)
                AND coalesce(ts < ?, ts <= ?, true)
            ORDER BY ts ASC
            LIMIT ?"#,
                    group_master_key,
                    recipient_id,
                    start_incl,
                    start_excl,
                    end_incl,
                    end_excl,
                    limit as i64
                )
                .fetch_all(&self.db)
                .await?
            }
        };

        Ok(Box::new(rows.into_iter().map(TryInto::try_into)))
    }

    async fn clear_contacts(&mut self) -> Result<(), Self::ContentsStoreError> {
        let mut transaction = self.begin_write().await.into_protocol_error()?;
        query!("DELETE FROM contacts")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM blocked_contacts")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM contacts_verification_state")
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await.into_protocol_error()?;
        Ok(())
    }

    async fn save_contact(&mut self, contact: &Contact) -> Result<(), Self::ContentsStoreError> {
        let profile_key: &[u8] = contact.profile_key.as_ref();
        let avatar_bytes = contact.avatar.as_ref().map(|a| a.reader.to_vec());
        let phone_number = contact.phone_number.as_ref().map(|p| p.to_string());

        let mut tx = self.begin_write().await?;

        query!(
            "INSERT OR REPLACE INTO contacts
            VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
            contact.uuid,
            phone_number,
            contact.name,
            profile_key,
            contact.expire_timer,
            contact.expire_timer_version,
            contact.inbox_position,
            avatar_bytes,
        )
        .execute(&mut *tx)
        .await?;

        let Verified {
            identity_key,
            state,
            ..
        } = &contact.verified;
        let is_verified = match verified::State::try_from(state.unwrap_or_default()) {
            Err(_) | Ok(verified::State::Default) => None,
            Ok(verified::State::Unverified) => Some(false),
            Ok(verified::State::Verified) => Some(true),
        };

        if let Some(identity_key) = identity_key {
            query!(
                "INSERT OR REPLACE INTO contacts_verification_state(
                    destination_aci, identity_key, is_verified
                ) VALUES(?, ?, ?)",
                contact.uuid,
                identity_key,
                is_verified,
            )
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;

        Ok(())
    }

    async fn contacts(&self) -> Result<Self::ContactsIter, Self::ContentsStoreError> {
        let sql_contacts = query_as!(
            SqlContact,
            r#"SELECT
                uuid AS "uuid: _",
                phone_number,
                name,
                profile_key,
                expire_timer,
                expire_timer_version,
                inbox_position,
                avatar,
                destination_aci AS "destination_aci: _",
                identity_key,
                is_verified
            FROM contacts c
            LEFT JOIN contacts_verification_state cv ON c.uuid = cv.destination_aci
            ORDER BY c.inbox_position"#
        )
        .fetch_all(&self.db)
        .await?;
        Ok(Box::new(sql_contacts.into_iter().map(TryInto::try_into)))
    }

    async fn contact_by_id(
        &self,
        id: &ServiceId,
    ) -> Result<Option<Contact>, Self::ContentsStoreError> {
        let id = id.raw_uuid();
        query_as!(
            SqlContact,
            r#"SELECT
                uuid AS "uuid: _",
                phone_number,
                name,
                profile_key,
                expire_timer,
                expire_timer_version,
                inbox_position,
                avatar,
                destination_aci AS "destination_aci: _",
                identity_key,
                is_verified
            FROM contacts c
            LEFT JOIN contacts_verification_state cv ON c.uuid = cv.destination_aci
            WHERE c.uuid = ?"#,
            id
        )
        .fetch_optional(&self.db)
        .await?
        .map(TryInto::try_into)
        .transpose()
    }

    async fn clear_groups(&mut self) -> Result<(), Self::ContentsStoreError> {
        let mut transaction = self.begin_write().await.into_protocol_error()?;
        query!("DELETE FROM groups")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM group_avatars")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM left_groups")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM blocked_groups")
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await.into_protocol_error()?;
        Ok(())
    }

    async fn save_group(
        &self,
        master_key: GroupMasterKeyBytes,
        group: impl Into<Group>,
    ) -> Result<(), Self::ContentsStoreError> {
        let g = SqlGroup::from_group(&master_key, group.into());
        let master_key = g.master_key.as_ref();
        let mut transaction = self.begin_write().await?;
        query(UPSERT_GROUP_SQL)
            .bind(master_key)
            .bind(g.title)
            .bind(g.revision)
            .bind(g.invite_link_password)
            .bind(g.access_control)
            .bind(g.avatar)
            .bind(g.description)
            .bind(g.members)
            .bind(g.pending_members)
            .bind(g.requesting_members)
            .bind(g.disappearing_messages_timer)
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM left_groups WHERE master_key = ?", master_key)
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await?;
        Ok(())
    }

    async fn mark_group_left(
        &self,
        master_key: GroupMasterKeyBytes,
    ) -> Result<(), Self::ContentsStoreError> {
        let master_key = master_key.as_slice();
        query!(
            "INSERT OR IGNORE INTO left_groups (master_key) VALUES (?)",
            master_key
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn remove_group(
        &self,
        master_key: GroupMasterKeyBytes,
    ) -> Result<(), Self::ContentsStoreError> {
        let mut transaction = self.begin_write().await.into_protocol_error()?;
        let master_key = master_key.as_slice();
        query("DELETE FROM group_avatars WHERE group_master_key = ?")
            .bind(master_key)
            .execute(&mut *transaction)
            .await?;
        query("DELETE FROM groups WHERE master_key = ?")
            .bind(master_key)
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await.into_protocol_error()?;
        Ok(())
    }

    async fn reconcile_groups(
        &self,
        active_groups: Vec<(GroupMasterKeyBytes, Group)>,
        stale_groups: Vec<GroupMasterKeyBytes>,
    ) -> Result<(), Self::ContentsStoreError> {
        let mut transaction = self.begin_write().await.into_protocol_error()?;

        for (master_key, group) in active_groups {
            let g = SqlGroup::from_group(&master_key, group);
            let master_key = g.master_key.as_ref();
            query(UPSERT_GROUP_SQL)
                .bind(master_key)
                .bind(g.title)
                .bind(g.revision)
                .bind(g.invite_link_password)
                .bind(g.access_control)
                .bind(g.avatar)
                .bind(g.description)
                .bind(g.members)
                .bind(g.pending_members)
                .bind(g.requesting_members)
                .bind(g.disappearing_messages_timer)
                .execute(&mut *transaction)
                .await?;
            query!("DELETE FROM left_groups WHERE master_key = ?", master_key)
                .execute(&mut *transaction)
                .await?;
        }

        for master_key in stale_groups {
            let master_key = master_key.as_slice();
            query("DELETE FROM group_avatars WHERE group_master_key = ?")
                .bind(master_key)
                .execute(&mut *transaction)
                .await?;
            query("DELETE FROM groups WHERE master_key = ?")
                .bind(master_key)
                .execute(&mut *transaction)
                .await?;
        }

        transaction.commit().await.into_protocol_error()?;
        Ok(())
    }

    async fn is_group_left(
        &self,
        master_key: GroupMasterKeyBytes,
    ) -> Result<bool, Self::ContentsStoreError> {
        let master_key = master_key.as_slice();
        let left = query_scalar!(
            "SELECT EXISTS(SELECT 1 FROM left_groups WHERE master_key = ?)",
            master_key
        )
        .fetch_one(&self.db)
        .await?;
        Ok(left != 0)
    }

    async fn set_blocked(
        &mut self,
        thread: &Thread,
        blocked: bool,
    ) -> Result<(), Self::ContentsStoreError> {
        match (thread, blocked) {
            (Thread::Contact(service_id), true) => {
                let uuid = service_id.raw_uuid();
                query!(
                    "INSERT OR IGNORE INTO blocked_contacts (uuid) VALUES (?)",
                    uuid
                )
                .execute(&self.db)
                .await?;
            }
            (Thread::Contact(service_id), false) => {
                let uuid = service_id.raw_uuid();
                query!("DELETE FROM blocked_contacts WHERE uuid = ?", uuid)
                    .execute(&self.db)
                    .await?;
            }
            (Thread::Group(master_key), true) => {
                let master_key = master_key.as_slice();
                query!(
                    "INSERT OR IGNORE INTO blocked_groups (master_key) VALUES (?)",
                    master_key
                )
                .execute(&self.db)
                .await?;
            }
            (Thread::Group(master_key), false) => {
                let master_key = master_key.as_slice();
                query!(
                    "DELETE FROM blocked_groups WHERE master_key = ?",
                    master_key
                )
                .execute(&self.db)
                .await?;
            }
        }
        Ok(())
    }

    async fn is_blocked(&self, thread: &Thread) -> Result<bool, Self::ContentsStoreError> {
        let blocked = match thread {
            Thread::Contact(service_id) => {
                let uuid = service_id.raw_uuid();
                query_scalar!(
                    "SELECT EXISTS(SELECT 1 FROM blocked_contacts WHERE uuid = ?)",
                    uuid
                )
                .fetch_one(&self.db)
                .await?
            }
            Thread::Group(master_key) => {
                let master_key = master_key.as_slice();
                query_scalar!(
                    "SELECT EXISTS(SELECT 1 FROM blocked_groups WHERE master_key = ?)",
                    master_key
                )
                .fetch_one(&self.db)
                .await?
            }
        };
        Ok(blocked != 0)
    }

    async fn blocked(&self) -> Result<Vec<Thread>, Self::ContentsStoreError> {
        let contacts = query_scalar!(r#"SELECT uuid AS "uuid: Uuid" FROM blocked_contacts"#)
            .fetch_all(&self.db)
            .await?;
        let groups = query_scalar!("SELECT master_key FROM blocked_groups")
            .fetch_all(&self.db)
            .await?;
        Ok(contacts
            .into_iter()
            .map(|uuid| Thread::Contact(Aci::from(uuid).into()))
            .chain(
                groups
                    .into_iter()
                    .filter_map(|master_key| Some(Thread::Group(master_key.try_into().ok()?))),
            )
            .collect())
    }

    async fn groups(&self) -> Result<Self::GroupsIter, Self::ContentsStoreError> {
        let sql_groups = query_as!(
            SqlGroup,
            r#"SELECT
                master_key,
                title,
                revision AS "revision: _",
                invite_link_password,
                access_control AS "access_control: _",
                avatar,
                description,
                members AS "members: _",
                pending_members AS "pending_members: _",
                requesting_members AS "requesting_members: _",
                disappearing_messages_timer
            FROM groups"#,
        )
        .fetch_all(&self.db)
        .await?;
        Ok(Box::new(sql_groups.into_iter().map(SqlGroup::into_group)))
    }

    async fn group(
        &self,
        master_key: GroupMasterKeyBytes,
    ) -> Result<Option<Group>, Self::ContentsStoreError> {
        let master_key_bytes = master_key.as_slice();
        query_as!(
            SqlGroup,
            r#"SELECT
                master_key,
                title,
                revision AS "revision: _",
                invite_link_password,
                access_control AS "access_control: _",
                avatar,
                description,
                members AS "members: _",
                pending_members AS "pending_members: _",
                requesting_members AS "requesting_members: _",
                disappearing_messages_timer
            FROM groups
            WHERE master_key = ?
            LIMIT 1"#,
            master_key_bytes,
        )
        .fetch_optional(&self.db)
        .await?
        .map(|g| g.into_group().map(|(_master_key, group)| group))
        .transpose()
    }

    async fn save_group_avatar(
        &self,
        master_key: GroupMasterKeyBytes,
        path: &str,
        avatar: &AvatarBytes,
    ) -> Result<(), Self::ContentsStoreError> {
        let master_key_bytes = master_key.as_slice();
        query!(
            "INSERT OR REPLACE INTO group_avatars(group_master_key, bytes, path) VALUES (?, ?, ?)",
            master_key_bytes,
            avatar,
            path,
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn group_avatar(
        &self,
        master_key: GroupMasterKeyBytes,
        path: &str,
    ) -> Result<Option<AvatarBytes>, Self::ContentsStoreError> {
        let master_key_bytes = master_key.as_slice();
        query_scalar!(
            "SELECT bytes FROM group_avatars WHERE group_master_key = ? AND path = ?",
            master_key_bytes,
            path,
        )
        .fetch_optional(&self.db)
        .await
        .map_err(From::from)
    }

    async fn upsert_profile_key(
        &mut self,
        uuid: &Uuid,
        key: ProfileKey,
    ) -> Result<bool, Self::ContentsStoreError> {
        let profile_key_bytes = key.bytes.as_slice();
        let res = query_scalar!(
            "INSERT OR REPLACE INTO profile_keys (uuid, key) VALUES (?, ?)",
            uuid,
            profile_key_bytes
        )
        .execute(&self.db)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn profile_key(
        &self,
        service_id: &ServiceId,
    ) -> Result<Option<ProfileKey>, Self::ContentsStoreError> {
        let uuid = service_id.raw_uuid();
        let profile_key = query_scalar!("SELECT key FROM profile_keys WHERE uuid = ?", uuid)
            .fetch_optional(&self.db)
            .await?
            .and_then(|bytes| bytes.try_into().ok().map(ProfileKey::create));
        Ok(profile_key)
    }

    async fn save_profile(
        &mut self,
        uuid: Uuid,
        key: ProfileKey,
        profile: Profile,
        fetched_at: DateTime<Utc>,
    ) -> Result<(), Self::ContentsStoreError> {
        self.upsert_profile_key(&uuid, key).await?;
        let Profile {
            name,
            about,
            about_emoji,
            avatar,
            unrestricted_unidentified_access,
        } = profile;
        let (given_name, family_name) = name.map(|n| (n.given_name, n.family_name)).unzip();
        let family_name = family_name.flatten();
        let fetched_at = fetched_at.timestamp_millis();
        query!(
            "INSERT OR REPLACE INTO profiles(
                uuid,
                given_name,
                family_name,
                about,
                about_emoji,
                avatar,
                unrestricted_unidentified_access,
                fetched_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            uuid,
            given_name,
            family_name,
            about,
            about_emoji,
            avatar,
            unrestricted_unidentified_access,
            fetched_at,
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn profile(
        &self,
        uuid: Uuid,
        key: ProfileKey,
    ) -> Result<Option<Profile>, Self::ContentsStoreError> {
        let profile_key_bytes = key.bytes.as_slice();
        let profile = query_as!(
            SqlProfile,
            "SELECT
                p.given_name,
                p.family_name,
                p.about,
                p.about_emoji,
                p.avatar,
                p.unrestricted_unidentified_access
            FROM profile_keys pk
            INNER JOIN profiles p ON p.uuid = pk.uuid
            WHERE pk.uuid = ? AND pk.key = ?",
            uuid,
            profile_key_bytes,
        )
        .fetch_optional(&self.db)
        .await?;
        Ok(profile.map(|p| p.into()))
    }

    async fn profile_fetched_at(
        &self,
        uuid: Uuid,
        key: ProfileKey,
    ) -> Result<Option<DateTime<Utc>>, Self::ContentsStoreError> {
        let profile_key_bytes = key.bytes.as_slice();
        let fetched_at = query_scalar!(
            "SELECT p.fetched_at
            FROM profile_keys pk
            INNER JOIN profiles p ON p.uuid = pk.uuid
            WHERE pk.uuid = ? AND pk.key = ?",
            uuid,
            profile_key_bytes,
        )
        .fetch_optional(&self.db)
        .await?
        .flatten();
        Ok(fetched_at.and_then(|ms| Utc.timestamp_millis_opt(ms).single()))
    }

    async fn save_profile_avatar(
        &mut self,
        uuid: Uuid,
        _key: ProfileKey,
        path: &str,
        avatar: &AvatarBytes,
    ) -> Result<(), Self::ContentsStoreError> {
        query!(
            "INSERT OR REPLACE INTO profile_avatars(uuid, bytes, path) VALUES (?, ?, ?)",
            uuid,
            avatar,
            path,
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn profile_avatar(
        &self,
        uuid: Uuid,
        _key: ProfileKey,
        path: &str,
    ) -> Result<Option<AvatarBytes>, Self::ContentsStoreError> {
        query_scalar!(
            "SELECT bytes FROM profile_avatars WHERE uuid = ? AND path = ?",
            uuid,
            path,
        )
        .fetch_optional(&self.db)
        .await
        .map_err(From::from)
    }

    async fn add_sticker_pack(
        &mut self,
        pack: &StickerPack,
    ) -> Result<(), Self::ContentsStoreError> {
        let manifest_json = Json(&pack.manifest);
        query!(
            "INSERT OR REPLACE INTO sticker_packs(id, key, manifest) VALUES(?, ?, ?)",
            pack.id,
            pack.key,
            manifest_json,
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn sticker_pack(
        &self,
        id: &[u8],
    ) -> Result<Option<StickerPack>, Self::ContentsStoreError> {
        let pack = query_as!(
            SqlStickerPack,
            r#"SELECT id, key, manifest AS "manifest: _" FROM sticker_packs WHERE id = ?"#,
            id
        )
        .fetch_optional(&self.db)
        .await?;
        Ok(pack.map(From::from))
    }

    async fn has_sticker_pack(&self, id: &[u8]) -> Result<bool, Self::ContentsStoreError> {
        Ok(query_scalar!(
            r#"SELECT EXISTS(SELECT 1 FROM sticker_packs WHERE id = ?) AS "installed: bool""#,
            id
        )
        .fetch_one(&self.db)
        .await?)
    }

    async fn sticker_pack_ids(&self) -> Result<Vec<Vec<u8>>, Self::ContentsStoreError> {
        Ok(query_scalar!("SELECT id FROM sticker_packs")
            .fetch_all(&self.db)
            .await?)
    }

    async fn remove_sticker_pack(&mut self, id: &[u8]) -> Result<bool, Self::ContentsStoreError> {
        let res = query!("DELETE FROM sticker_packs WHERE id = ?", id)
            .execute(&self.db)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn sticker_packs(&self) -> Result<Self::StickerPacksIter, Self::ContentsStoreError> {
        let sql_packs = query_as!(
            SqlStickerPack,
            r#"SELECT id, key, manifest AS "manifest: _" FROM sticker_packs"#,
        )
        .fetch_all(&self.db)
        .await?;
        Ok(Box::new(sql_packs.into_iter().map(|pack| Ok(pack.into()))))
    }

    async fn thread_for_sender_and_timestamp(
        &self,
        sender: &ServiceId,
        timestamp: u64,
    ) -> Result<Option<Thread>, Self::ContentsStoreError> {
        let timestamp: i64 = timestamp
            .try_into()
            .map_err(|_| SqliteStoreError::InvalidFormat)?;
        let sender_service_id = sender.service_id_string();
        let thread = query!(r#"SELECT group_master_key, recipient_id AS "recipient_id: Uuid" FROM threads JOIN thread_messages ON threads.id = thread_messages.thread_id WHERE sender_service_id = ? AND ts = ?"#, sender_service_id, timestamp)
            .fetch_optional(&self.db).await?;

        let Some(thread) = thread else {
            return Ok(None);
        };

        match (thread.group_master_key, thread.recipient_id) {
            (Some(group_master_key), None) => {
                Ok(group_master_key.try_into().ok().map(Thread::Group))
            }
            (None, Some(contact)) => Ok(Some(Thread::Contact(ServiceId::Aci(contact.into())))),
            _ => panic!("Thread table stored both group master key and recipient"),
        }
    }
}

trait ThreadExt {
    fn group_master_key(&self) -> Option<&[u8]>;
    fn recipient_id(&self) -> Option<Uuid>;

    fn unzip(&self) -> (Option<&[u8]>, Option<Uuid>) {
        (self.group_master_key(), self.recipient_id())
    }
}

impl ThreadExt for Thread {
    fn group_master_key(&self) -> Option<&[u8]> {
        match self {
            Thread::Contact(_) => None,
            Thread::Group(master_key) => Some(master_key.as_slice()),
        }
    }

    fn recipient_id(&self) -> Option<Uuid> {
        match self {
            Thread::Contact(service_id) => Some(service_id.raw_uuid()),
            Thread::Group(_) => None,
        }
    }
}

trait BoundExt {
    fn into_sql_bound(self) -> (Option<i64>, Option<i64>);
}

impl BoundExt for Bound<&u64> {
    fn into_sql_bound(self) -> (Option<i64>, Option<i64>) {
        match self {
            Bound::Excluded(x) => (Some(*x as i64), None),
            Bound::Included(x) => (None, Some(*x as i64)),
            Bound::Unbounded => (None, None),
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::{TimeZone, Utc};
    use presage::{
        libsignal_service::{
            content::{Content, ContentBody, DataMessage, Metadata},
            groups_v2::Role,
            prelude::ProfileKey,
            protocol::{Aci, DeviceId, ServiceId},
            zkgroup::GroupMasterKeyBytes,
        },
        model::groups::{Group, Member},
        store::{ContentsStore, StickerPack, Thread},
    };
    use sqlx::query;
    use uuid::Uuid;

    use crate::{OnNewIdentity, SqliteStore};

    fn group(member: Aci) -> Group {
        group_with_title(member, "test group")
    }

    fn group_with_title(member: Aci, title: &str) -> Group {
        Group {
            title: title.into(),
            avatar: "avatar/path".into(),
            disappearing_messages_timer: None,
            access_control: None,
            revision: 7,
            members: vec![Member {
                aci: member,
                role: Role::Administrator,
                profile_key: ProfileKey::create([7; 32]),
                joined_at_revision: 1,
                label: None,
                label_emoji: None,
            }],
            pending_members: Vec::new(),
            requesting_members: Vec::new(),
            invite_link_password: Vec::new(),
            description: None,
        }
    }

    fn message(sender: ServiceId, destination: ServiceId, timestamp: u64) -> Content {
        let datetime = Utc.timestamp_millis_opt(timestamp as i64).unwrap();
        Content {
            metadata: Metadata {
                sender,
                destination,
                sender_device: DeviceId::try_from(1u32).unwrap(),
                server_guid: None,
                client_timestamp: datetime,
                server_timestamp: datetime,
                needs_receipt: false,
                unidentified_sender: false,
                was_plaintext: false,
                pni_verified: None,
            },
            body: ContentBody::DataMessage(DataMessage {
                body: Some("hello".into()),
                timestamp: Some(timestamp),
                ..Default::default()
            }),
        }
    }

    #[tokio::test]
    async fn upsert_profile_key_reports_the_write() -> Result<(), Box<dyn std::error::Error>> {
        let mut store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
        let uuid = Uuid::nil();
        let key = ProfileKey::create([1u8; 32]);

        assert!(store.upsert_profile_key(&uuid, key).await?);
        assert!(store.upsert_profile_key(&uuid, key).await?);

        Ok(())
    }

    #[tokio::test]
    async fn tracks_only_messages_saved_after_projection_initialization() {
        let path = std::env::temp_dir().join(format!(
            "presage-message-projection-{}.sqlite",
            rand::random::<u64>()
        ));
        let store = SqliteStore::open(path.to_str().unwrap(), OnNewIdentity::Reject)
            .await
            .unwrap();
        let sender = ServiceId::Aci(Aci::from(Uuid::from_u128(1)));
        let destination = ServiceId::Aci(Aci::from(Uuid::from_u128(2)));
        let thread = Thread::Contact(sender);

        let historical = message(sender, destination, 1_000);
        store.save_message(&thread, historical).await.unwrap();
        store
            .initialize_message_projection("test-client")
            .await
            .unwrap();
        assert!(
            store
                .unprojected_messages("test-client")
                .await
                .unwrap()
                .is_empty()
        );

        let pending = message(sender, destination, 2_000);
        store.save_message(&thread, pending.clone()).await.unwrap();
        let unprojected = store.unprojected_messages("test-client").await.unwrap();
        assert_eq!(unprojected.len(), 1);
        assert_eq!(
            unprojected[0].metadata.client_timestamp.timestamp_millis(),
            2_000
        );

        store
            .mark_message_projected("test-client", &pending)
            .await
            .unwrap();
        assert!(
            store
                .unprojected_messages("test-client")
                .await
                .unwrap()
                .is_empty()
        );

        store.db.close().await;
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn removes_one_group_and_its_avatar() {
        let store = SqliteStore::open(":memory:", OnNewIdentity::Reject)
            .await
            .unwrap();
        let member = Aci::from(Uuid::from_u128(1));
        let removed_key: GroupMasterKeyBytes = [1; 32];
        let retained_key: GroupMasterKeyBytes = [2; 32];

        store.save_group(removed_key, group(member)).await.unwrap();
        let avatar = vec![1, 2, 3];
        store
            .save_group_avatar(removed_key, "avatar", &avatar)
            .await
            .unwrap();
        store.save_group(retained_key, group(member)).await.unwrap();

        store.remove_group(removed_key).await.unwrap();

        assert!(store.group(removed_key).await.unwrap().is_none());
        assert!(
            store
                .group_avatar(removed_key, "avatar")
                .await
                .unwrap()
                .is_none()
        );
        assert!(store.group(retained_key).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn reconciles_groups_and_avatars_atomically() {
        let store = SqliteStore::open(":memory:", OnNewIdentity::Reject)
            .await
            .unwrap();
        let member = Aci::from(Uuid::from_u128(1));
        let active_key: GroupMasterKeyBytes = [1; 32];
        let new_key: GroupMasterKeyBytes = [2; 32];
        let stale_key: GroupMasterKeyBytes = [3; 32];
        let avatar = vec![4, 5, 6];

        store.save_group(active_key, group(member)).await.unwrap();
        store
            .save_group_avatar(active_key, "avatar", &avatar)
            .await
            .unwrap();
        store.save_group(stale_key, group(member)).await.unwrap();
        store
            .save_group_avatar(stale_key, "avatar", &avatar)
            .await
            .unwrap();

        store
            .reconcile_groups(
                vec![
                    (active_key, group_with_title(member, "updated")),
                    (new_key, group_with_title(member, "new")),
                ],
                vec![stale_key],
            )
            .await
            .unwrap();

        assert_eq!(
            store.group(active_key).await.unwrap().unwrap().title,
            "updated"
        );
        assert_eq!(
            store.group_avatar(active_key, "avatar").await.unwrap(),
            Some(avatar)
        );
        assert_eq!(store.group(new_key).await.unwrap().unwrap().title, "new");
        assert!(store.group(stale_key).await.unwrap().is_none());
        assert!(
            store
                .group_avatar(stale_key, "avatar")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn rolls_back_a_failed_group_reconciliation() {
        let store = SqliteStore::open(":memory:", OnNewIdentity::Reject)
            .await
            .unwrap();
        let member = Aci::from(Uuid::from_u128(1));
        let active_key: GroupMasterKeyBytes = [1; 32];
        let stale_key: GroupMasterKeyBytes = [2; 32];
        let failing_key: GroupMasterKeyBytes = [3; 32];
        let avatar = vec![7, 8, 9];

        store
            .save_group(active_key, group_with_title(member, "original"))
            .await
            .unwrap();
        store.save_group(stale_key, group(member)).await.unwrap();
        store
            .save_group_avatar(stale_key, "avatar", &avatar)
            .await
            .unwrap();
        store
            .save_group(failing_key, group_with_title(member, "fail delete"))
            .await
            .unwrap();
        store
            .save_group_avatar(failing_key, "avatar", &avatar)
            .await
            .unwrap();
        query(
            "CREATE TRIGGER fail_group_reconcile BEFORE DELETE ON groups \
             WHEN OLD.title = 'fail delete' BEGIN \
             SELECT RAISE(ABORT, 'forced reconcile failure'); END",
        )
        .execute(&store.db)
        .await
        .unwrap();

        let result = store
            .reconcile_groups(
                vec![(active_key, group_with_title(member, "updated"))],
                vec![stale_key, failing_key],
            )
            .await;

        assert!(result.is_err());
        assert_eq!(
            store.group(active_key).await.unwrap().unwrap().title,
            "original"
        );
        assert!(store.group(stale_key).await.unwrap().is_some());
        assert_eq!(
            store.group_avatar(stale_key, "avatar").await.unwrap(),
            Some(avatar.clone())
        );
        assert!(store.group(failing_key).await.unwrap().is_some());
        assert_eq!(
            store.group_avatar(failing_key, "avatar").await.unwrap(),
            Some(avatar)
        );
    }

    #[tokio::test]
    async fn saving_a_left_group_clears_the_mark() -> Result<(), Box<dyn std::error::Error>> {
        let store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
        let master_key = [1u8; 32];

        assert!(!store.is_group_left(master_key).await?);
        store.mark_group_left(master_key).await?;
        store.mark_group_left(master_key).await?;
        assert!(store.is_group_left(master_key).await?);

        let group = Group {
            title: "group".into(),
            avatar: String::new(),
            disappearing_messages_timer: None,
            access_control: None,
            revision: 1,
            members: vec![],
            pending_members: vec![],
            requesting_members: vec![],
            invite_link_password: vec![],
            description: None,
        };
        store.save_group(master_key, group).await?;
        assert!(!store.is_group_left(master_key).await?);

        Ok(())
    }

    #[tokio::test]
    async fn sticker_pack_lookups_follow_installs() -> Result<(), Box<dyn std::error::Error>> {
        let mut store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
        let pack = StickerPack {
            id: vec![1; 16],
            key: vec![2; 32],
            manifest: presage::store::StickerPackManifest {
                title: "pack".into(),
                author: "author".into(),
                cover: None,
                stickers: vec![],
            },
        };

        assert!(!store.has_sticker_pack(&pack.id).await?);
        assert!(store.sticker_pack_ids().await?.is_empty());
        store.add_sticker_pack(&pack).await?;
        assert!(store.has_sticker_pack(&pack.id).await?);
        assert!(!store.has_sticker_pack(&[3; 16]).await?);
        assert_eq!(store.sticker_pack_ids().await?, vec![pack.id.clone()]);
        store.remove_sticker_pack(&pack.id).await?;
        assert!(!store.has_sticker_pack(&pack.id).await?);

        Ok(())
    }
}
