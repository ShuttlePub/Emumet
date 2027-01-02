pub mod activitypub;
mod auth_assurance;
mod auth_settings;
mod config;
mod crypto;
mod database;
mod entity;
mod error;
mod event;
mod event_store;
mod home_link;
mod http_signing;
pub mod id;
mod link_consent;
mod link_management;
mod login_consent;
mod permission;
mod post_relay;
mod projection;
mod read_model;
mod repository;
mod storage;

#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils;

pub use id::*;

pub use self::error::*;

#[cfg(feature = "prelude")]
pub mod prelude {
    pub mod entity {
        pub use crate::entity::*;
    }
}

#[cfg(feature = "interfaces")]
pub mod interfaces {
    pub mod auth_assurance {
        pub use crate::auth_assurance::*;
    }
    pub mod auth_settings {
        pub use crate::auth_settings::*;
    }
    pub mod post_relay {
        pub use crate::post_relay::*;
    }
    pub mod home_link {
        pub use crate::home_link::*;
    }
    pub mod link_consent {
        pub use crate::link_consent::*;
    }
    pub mod link_management {
        pub use crate::link_management::*;
    }
    pub mod crypto {
        pub use crate::crypto::*;
    }
    pub mod database {
        pub use crate::database::*;
    }
    pub mod event {
        pub use crate::event::*;
    }
    pub mod event_store {
        pub use crate::event_store::*;
    }
    pub mod read_model {
        pub use crate::read_model::*;
    }
    pub mod repository {
        pub use crate::entity::{
            DependOnInstanceIdentityRepository, DependOnProfileSigningKeyRepository,
            DependOnSigningKeyRepository, InstanceIdentityRepository, ProfileSigningKeyRepository,
            SigningKeyRepository,
        };
        pub use crate::repository::*;
    }
    pub mod login_consent {
        pub use crate::login_consent::*;
    }
    pub mod permission {
        pub use crate::permission::*;
    }
    pub mod projection {
        pub use crate::projection::*;
    }
    pub mod http_signing {
        pub use crate::http_signing::*;
    }
    pub mod config {
        pub use crate::config::*;
    }
    pub mod storage {
        pub use crate::storage::*;
    }
}

/// Macro to delegate database-related DependOn* traits to a field.
///
/// This macro generates implementations for:
/// - DependOnDatabaseConnection
/// - DependOnAccountReadModel, DependOnAccountEventStore
/// - DependOnAuthAccountRepository
/// - DependOnProfileReadModel, DependOnProfileEventStore
/// - DependOnMetadataReadModel, DependOnMetadataEventStore
/// - DependOnAuthHostRepository
/// - DependOnFollowRepository
/// - DependOnRemoteAccountRepository
/// - DependOnImageRepository
/// - DependOnSigningKeyRepository
/// - DependOnProfileSigningKeyRepository
/// - DependOnInstanceIdentityRepository
///
/// # Usage
/// ```ignore
/// impl_database_delegation!(Handler, pgpool, PostgresDatabase);
/// ```
///
/// When switching DB implementation, only the macro arguments need to change:
/// ```ignore
/// impl_database_delegation!(Handler, db, MysqlDatabase);
/// ```
#[macro_export]
macro_rules! impl_database_delegation {
    ($impl_type:ty, $field:ident, $db_type:ty) => {
        impl $crate::interfaces::database::DependOnDatabaseConnection for $impl_type {
            type DatabaseConnection = $db_type;
            fn database_connection(&self) -> &Self::DatabaseConnection {
                &self.$field
            }
        }

        impl $crate::interfaces::database::DependOnTransactionManager for $impl_type {
            type TransactionManager = $db_type;
            fn transaction_manager(&self) -> &Self::TransactionManager {
                &self.$field
            }
        }

        impl $crate::interfaces::read_model::DependOnAccountReadModel for $impl_type {
            type AccountReadModel = <$db_type as $crate::interfaces::read_model::DependOnAccountReadModel>::AccountReadModel;
            fn account_read_model(&self) -> &Self::AccountReadModel {
                $crate::interfaces::read_model::DependOnAccountReadModel::account_read_model(&self.$field)
            }
        }

        impl $crate::interfaces::event_store::DependOnAccountEventStore for $impl_type {
            type AccountEventStore = <$db_type as $crate::interfaces::event_store::DependOnAccountEventStore>::AccountEventStore;
            fn account_event_store(&self) -> &Self::AccountEventStore {
                $crate::interfaces::event_store::DependOnAccountEventStore::account_event_store(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnAuthAccountRepository for $impl_type {
            type AuthAccountRepository = <$db_type as $crate::interfaces::repository::DependOnAuthAccountRepository>::AuthAccountRepository;
            fn auth_account_repository(&self) -> &Self::AuthAccountRepository {
                $crate::interfaces::repository::DependOnAuthAccountRepository::auth_account_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnOrganizationMembershipRepository for $impl_type {
            type OrganizationMembershipRepository = <$db_type as $crate::interfaces::repository::DependOnOrganizationMembershipRepository>::OrganizationMembershipRepository;
            fn organization_membership_repository(&self) -> &Self::OrganizationMembershipRepository {
                $crate::interfaces::repository::DependOnOrganizationMembershipRepository::organization_membership_repository(&self.$field)
            }
        }

        impl $crate::interfaces::read_model::DependOnProfileReadModel for $impl_type {
            type ProfileReadModel = <$db_type as $crate::interfaces::read_model::DependOnProfileReadModel>::ProfileReadModel;
            fn profile_read_model(&self) -> &Self::ProfileReadModel {
                $crate::interfaces::read_model::DependOnProfileReadModel::profile_read_model(&self.$field)
            }
        }

        impl $crate::interfaces::event_store::DependOnProfileEventStore for $impl_type {
            type ProfileEventStore = <$db_type as $crate::interfaces::event_store::DependOnProfileEventStore>::ProfileEventStore;
            fn profile_event_store(&self) -> &Self::ProfileEventStore {
                $crate::interfaces::event_store::DependOnProfileEventStore::profile_event_store(&self.$field)
            }
        }

        impl $crate::interfaces::read_model::DependOnMetadataReadModel for $impl_type {
            type MetadataReadModel = <$db_type as $crate::interfaces::read_model::DependOnMetadataReadModel>::MetadataReadModel;
            fn metadata_read_model(&self) -> &Self::MetadataReadModel {
                $crate::interfaces::read_model::DependOnMetadataReadModel::metadata_read_model(&self.$field)
            }
        }

        impl $crate::interfaces::event_store::DependOnMetadataEventStore for $impl_type {
            type MetadataEventStore = <$db_type as $crate::interfaces::event_store::DependOnMetadataEventStore>::MetadataEventStore;
            fn metadata_event_store(&self) -> &Self::MetadataEventStore {
                $crate::interfaces::event_store::DependOnMetadataEventStore::metadata_event_store(&self.$field)
            }
        }

        impl $crate::interfaces::read_model::DependOnAccountReportReadModel for $impl_type {
            type AccountReportReadModel = <$db_type as $crate::interfaces::read_model::DependOnAccountReportReadModel>::AccountReportReadModel;
            fn account_report_read_model(&self) -> &Self::AccountReportReadModel {
                $crate::interfaces::read_model::DependOnAccountReportReadModel::account_report_read_model(&self.$field)
            }
        }

        impl $crate::interfaces::event_store::DependOnAccountReportEventStore for $impl_type {
            type AccountReportEventStore = <$db_type as $crate::interfaces::event_store::DependOnAccountReportEventStore>::AccountReportEventStore;
            fn account_report_event_store(&self) -> &Self::AccountReportEventStore {
                $crate::interfaces::event_store::DependOnAccountReportEventStore::account_report_event_store(&self.$field)
            }
        }

        impl $crate::interfaces::read_model::DependOnProfileTransferRequestReadModel for $impl_type {
            type ProfileTransferRequestReadModel = <$db_type as $crate::interfaces::read_model::DependOnProfileTransferRequestReadModel>::ProfileTransferRequestReadModel;
            fn profile_transfer_request_read_model(&self) -> &Self::ProfileTransferRequestReadModel {
                $crate::interfaces::read_model::DependOnProfileTransferRequestReadModel::profile_transfer_request_read_model(&self.$field)
            }
        }

        impl $crate::interfaces::event_store::DependOnProfileTransferRequestEventStore for $impl_type {
            type ProfileTransferRequestEventStore = <$db_type as $crate::interfaces::event_store::DependOnProfileTransferRequestEventStore>::ProfileTransferRequestEventStore;
            fn profile_transfer_request_event_store(&self) -> &Self::ProfileTransferRequestEventStore {
                $crate::interfaces::event_store::DependOnProfileTransferRequestEventStore::profile_transfer_request_event_store(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnAuthHostRepository for $impl_type {
            type AuthHostRepository = <$db_type as $crate::interfaces::repository::DependOnAuthHostRepository>::AuthHostRepository;
            fn auth_host_repository(&self) -> &Self::AuthHostRepository {
                $crate::interfaces::repository::DependOnAuthHostRepository::auth_host_repository(&self.$field)
            }
        }

        impl $crate::interfaces::post_relay::DependOnPostRelayStore for $impl_type {
            type PostRelayStore = <$db_type as $crate::interfaces::post_relay::DependOnPostRelayStore>::PostRelayStore;
            fn post_relay_store(&self) -> &Self::PostRelayStore {
                $crate::interfaces::post_relay::DependOnPostRelayStore::post_relay_store(&self.$field)
            }
        }

        impl $crate::interfaces::home_link::DependOnHomeLinkStore for $impl_type {
            type HomeLinkStore = <$db_type as $crate::interfaces::home_link::DependOnHomeLinkStore>::HomeLinkStore;
            fn home_link_store(&self) -> &Self::HomeLinkStore {
                $crate::interfaces::home_link::DependOnHomeLinkStore::home_link_store(&self.$field)
            }
        }

        impl $crate::interfaces::link_consent::DependOnLinkConsentStore for $impl_type {
            type LinkConsentStore = <$db_type as $crate::interfaces::link_consent::DependOnLinkConsentStore>::LinkConsentStore;
            fn link_consent_store(&self) -> &Self::LinkConsentStore {
                $crate::interfaces::link_consent::DependOnLinkConsentStore::link_consent_store(&self.$field)
            }
        }

        impl $crate::interfaces::link_consent::DependOnLinkPrivateSetting for $impl_type {
            type LinkPrivateSetting = <$db_type as $crate::interfaces::link_consent::DependOnLinkPrivateSetting>::LinkPrivateSetting;
            fn link_private_setting(&self) -> &Self::LinkPrivateSetting {
                $crate::interfaces::link_consent::DependOnLinkPrivateSetting::link_private_setting(&self.$field)
            }
        }

        impl $crate::interfaces::link_consent::DependOnOrganizationRoleLock for $impl_type {
            type OrganizationRoleLock = <$db_type as $crate::interfaces::link_consent::DependOnOrganizationRoleLock>::OrganizationRoleLock;
            fn organization_role_lock(&self) -> &Self::OrganizationRoleLock {
                $crate::interfaces::link_consent::DependOnOrganizationRoleLock::organization_role_lock(&self.$field)
            }
        }

        impl $crate::interfaces::link_management::DependOnLinkManagementStore for $impl_type {
            type LinkManagementStore = <$db_type as $crate::interfaces::link_management::DependOnLinkManagementStore>::LinkManagementStore;
            fn link_management_store(&self) -> &Self::LinkManagementStore {
                $crate::interfaces::link_management::DependOnLinkManagementStore::link_management_store(&self.$field)
            }
        }

        impl $crate::interfaces::link_consent::DependOnLinkAuditStore for $impl_type {
            type LinkAuditStore = <$db_type as $crate::interfaces::link_consent::DependOnLinkAuditStore>::LinkAuditStore;
            fn link_audit_store(&self) -> &Self::LinkAuditStore {
                $crate::interfaces::link_consent::DependOnLinkAuditStore::link_audit_store(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnFollowRepository for $impl_type {
            type FollowRepository = <$db_type as $crate::interfaces::repository::DependOnFollowRepository>::FollowRepository;
            fn follow_repository(&self) -> &Self::FollowRepository {
                $crate::interfaces::repository::DependOnFollowRepository::follow_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnOutboxActivityRepository for $impl_type {
            type OutboxActivityRepository = <$db_type as $crate::interfaces::repository::DependOnOutboxActivityRepository>::OutboxActivityRepository;
            fn outbox_activity_repository(&self) -> &Self::OutboxActivityRepository {
                $crate::interfaces::repository::DependOnOutboxActivityRepository::outbox_activity_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnRemoteAccountRepository for $impl_type {
            type RemoteAccountRepository = <$db_type as $crate::interfaces::repository::DependOnRemoteAccountRepository>::RemoteAccountRepository;
            fn remote_account_repository(&self) -> &Self::RemoteAccountRepository {
                $crate::interfaces::repository::DependOnRemoteAccountRepository::remote_account_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnImageRepository for $impl_type {
            type ImageRepository = <$db_type as $crate::interfaces::repository::DependOnImageRepository>::ImageRepository;
            fn image_repository(&self) -> &Self::ImageRepository {
                $crate::interfaces::repository::DependOnImageRepository::image_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnSigningKeyRepository for $impl_type {
            type SigningKeyRepository = <$db_type as $crate::interfaces::repository::DependOnSigningKeyRepository>::SigningKeyRepository;
            fn signing_key_repository(&self) -> &Self::SigningKeyRepository {
                $crate::interfaces::repository::DependOnSigningKeyRepository::signing_key_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnProfileSigningKeyRepository for $impl_type {
            type ProfileSigningKeyRepository = <$db_type as $crate::interfaces::repository::DependOnProfileSigningKeyRepository>::ProfileSigningKeyRepository;
            fn profile_signing_key_repository(&self) -> &Self::ProfileSigningKeyRepository {
                $crate::interfaces::repository::DependOnProfileSigningKeyRepository::profile_signing_key_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnMasterKeyRepository for $impl_type {
            type MasterKeyRepository = <$db_type as $crate::interfaces::repository::DependOnMasterKeyRepository>::MasterKeyRepository;
            fn master_key_repository(&self) -> &Self::MasterKeyRepository {
                $crate::interfaces::repository::DependOnMasterKeyRepository::master_key_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnKeyOpsRepository for $impl_type {
            type KeyOpsRepository = <$db_type as $crate::interfaces::repository::DependOnKeyOpsRepository>::KeyOpsRepository;
            fn key_ops_repository(&self) -> &Self::KeyOpsRepository {
                $crate::interfaces::repository::DependOnKeyOpsRepository::key_ops_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnInstanceIdentityRepository for $impl_type {
            type InstanceIdentityRepository = <$db_type as $crate::interfaces::repository::DependOnInstanceIdentityRepository>::InstanceIdentityRepository;
            fn instance_identity_repository(&self) -> &Self::InstanceIdentityRepository {
                $crate::interfaces::repository::DependOnInstanceIdentityRepository::instance_identity_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnAccountRepository for $impl_type {
            type AccountRepository = <$db_type as $crate::interfaces::repository::DependOnAccountRepository>::AccountRepository;
            fn account_repository(&self) -> &Self::AccountRepository {
                $crate::interfaces::repository::DependOnAccountRepository::account_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnProfileRepository for $impl_type {
            type ProfileRepository = <$db_type as $crate::interfaces::repository::DependOnProfileRepository>::ProfileRepository;
            fn profile_repository(&self) -> &Self::ProfileRepository {
                $crate::interfaces::repository::DependOnProfileRepository::profile_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnMetadataRepository for $impl_type {
            type MetadataRepository = <$db_type as $crate::interfaces::repository::DependOnMetadataRepository>::MetadataRepository;
            fn metadata_repository(&self) -> &Self::MetadataRepository {
                $crate::interfaces::repository::DependOnMetadataRepository::metadata_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnAccountReportRepository for $impl_type {
            type AccountReportRepository = <$db_type as $crate::interfaces::repository::DependOnAccountReportRepository>::AccountReportRepository;
            fn account_report_repository(&self) -> &Self::AccountReportRepository {
                $crate::interfaces::repository::DependOnAccountReportRepository::account_report_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnProfileTransferRequestRepository for $impl_type {
            type ProfileTransferRequestRepository = <$db_type as $crate::interfaces::repository::DependOnProfileTransferRequestRepository>::ProfileTransferRequestRepository;
            fn profile_transfer_request_repository(&self) -> &Self::ProfileTransferRequestRepository {
                $crate::interfaces::repository::DependOnProfileTransferRequestRepository::profile_transfer_request_repository(&self.$field)
            }
        }

        impl $crate::interfaces::projection::DependOnProfileEventLog for $impl_type {
            type ProfileEventLog = <$db_type as $crate::interfaces::projection::DependOnProfileEventLog>::ProfileEventLog;
            fn profile_event_log(&self) -> &Self::ProfileEventLog {
                $crate::interfaces::projection::DependOnProfileEventLog::profile_event_log(&self.$field)
            }
        }

        impl $crate::interfaces::projection::DependOnProfileProjectionWriter for $impl_type {
            type ProfileProjectionWriter = <$db_type as $crate::interfaces::projection::DependOnProfileProjectionWriter>::ProfileProjectionWriter;
            fn profile_projection_writer(&self) -> &Self::ProfileProjectionWriter {
                $crate::interfaces::projection::DependOnProfileProjectionWriter::profile_projection_writer(&self.$field)
            }
        }

        impl $crate::interfaces::projection::DependOnMetadataEventLog for $impl_type {
            type MetadataEventLog = <$db_type as $crate::interfaces::projection::DependOnMetadataEventLog>::MetadataEventLog;
            fn metadata_event_log(&self) -> &Self::MetadataEventLog {
                $crate::interfaces::projection::DependOnMetadataEventLog::metadata_event_log(&self.$field)
            }
        }

        impl $crate::interfaces::projection::DependOnMetadataProjectionWriter for $impl_type {
            type MetadataProjectionWriter = <$db_type as $crate::interfaces::projection::DependOnMetadataProjectionWriter>::MetadataProjectionWriter;
            fn metadata_projection_writer(&self) -> &Self::MetadataProjectionWriter {
                $crate::interfaces::projection::DependOnMetadataProjectionWriter::metadata_projection_writer(&self.$field)
            }
        }

        impl $crate::interfaces::projection::DependOnAccountReportEventLog for $impl_type {
            type AccountReportEventLog = <$db_type as $crate::interfaces::projection::DependOnAccountReportEventLog>::AccountReportEventLog;
            fn account_report_event_log(&self) -> &Self::AccountReportEventLog {
                $crate::interfaces::projection::DependOnAccountReportEventLog::account_report_event_log(&self.$field)
            }
        }

        impl $crate::interfaces::projection::DependOnAccountReportProjectionWriter for $impl_type {
            type AccountReportProjectionWriter = <$db_type as $crate::interfaces::projection::DependOnAccountReportProjectionWriter>::AccountReportProjectionWriter;
            fn account_report_projection_writer(&self) -> &Self::AccountReportProjectionWriter {
                $crate::interfaces::projection::DependOnAccountReportProjectionWriter::account_report_projection_writer(&self.$field)
            }
        }

        impl $crate::interfaces::projection::DependOnAccountEventLog for $impl_type {
            type AccountEventLog = <$db_type as $crate::interfaces::projection::DependOnAccountEventLog>::AccountEventLog;
            fn account_event_log(&self) -> &Self::AccountEventLog {
                $crate::interfaces::projection::DependOnAccountEventLog::account_event_log(&self.$field)
            }
        }

        impl $crate::interfaces::projection::DependOnProjectionCheckpointStore for $impl_type {
            type ProjectionCheckpointStore = <$db_type as $crate::interfaces::projection::DependOnProjectionCheckpointStore>::ProjectionCheckpointStore;
            fn projection_checkpoint_store(&self) -> &Self::ProjectionCheckpointStore {
                $crate::interfaces::projection::DependOnProjectionCheckpointStore::projection_checkpoint_store(&self.$field)
            }
        }

        impl $crate::interfaces::projection::DependOnAccountProjectionWriter for $impl_type {
            type AccountProjectionWriter = <$db_type as $crate::interfaces::projection::DependOnAccountProjectionWriter>::AccountProjectionWriter;
            fn account_projection_writer(&self) -> &Self::AccountProjectionWriter {
                $crate::interfaces::projection::DependOnAccountProjectionWriter::account_projection_writer(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnBlockRepository for $impl_type {
            type BlockRepository = <$db_type as $crate::interfaces::repository::DependOnBlockRepository>::BlockRepository;
            fn block_repository(&self) -> &Self::BlockRepository {
                $crate::interfaces::repository::DependOnBlockRepository::block_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnMuteRepository for $impl_type {
            type MuteRepository = <$db_type as $crate::interfaces::repository::DependOnMuteRepository>::MuteRepository;
            fn mute_repository(&self) -> &Self::MuteRepository {
                $crate::interfaces::repository::DependOnMuteRepository::mute_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnDomainControlRepository for $impl_type {
            type DomainControlRepository = <$db_type as $crate::interfaces::repository::DependOnDomainControlRepository>::DomainControlRepository;
            fn domain_control_repository(&self) -> &Self::DomainControlRepository {
                $crate::interfaces::repository::DependOnDomainControlRepository::domain_control_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnAuthMailRepository for $impl_type {
            type AuthMailRepository = <$db_type as $crate::interfaces::repository::DependOnAuthMailRepository>::AuthMailRepository;
            fn auth_mail_repository(&self) -> &Self::AuthMailRepository {
                $crate::interfaces::repository::DependOnAuthMailRepository::auth_mail_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnRegistrationSourceRepository for $impl_type {
            type RegistrationSourceRepository = <$db_type as $crate::interfaces::repository::DependOnRegistrationSourceRepository>::RegistrationSourceRepository;
            fn registration_source_repository(&self) -> &Self::RegistrationSourceRepository {
                $crate::interfaces::repository::DependOnRegistrationSourceRepository::registration_source_repository(&self.$field)
            }
        }

        impl $crate::interfaces::auth_settings::DependOnPasskeyNameRepository for $impl_type {
            type PasskeyNameRepository = <$db_type as $crate::interfaces::auth_settings::DependOnPasskeyNameRepository>::PasskeyNameRepository;
            fn passkey_name_repository(&self) -> &Self::PasskeyNameRepository {
                $crate::interfaces::auth_settings::DependOnPasskeyNameRepository::passkey_name_repository(&self.$field)
            }
        }

        impl $crate::interfaces::auth_settings::DependOnFirstRegistrationRepository for $impl_type {
            type FirstRegistrationRepository = <$db_type as $crate::interfaces::auth_settings::DependOnFirstRegistrationRepository>::FirstRegistrationRepository;
            fn first_registration_repository(&self) -> &Self::FirstRegistrationRepository {
                $crate::interfaces::auth_settings::DependOnFirstRegistrationRepository::first_registration_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnRegistrationEnforcementProbeRepository for $impl_type {
            type RegistrationEnforcementProbeRepository = <$db_type as $crate::interfaces::repository::DependOnRegistrationEnforcementProbeRepository>::RegistrationEnforcementProbeRepository;
            fn registration_enforcement_probe_repository(&self) -> &Self::RegistrationEnforcementProbeRepository {
                $crate::interfaces::repository::DependOnRegistrationEnforcementProbeRepository::registration_enforcement_probe_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnRegistrationGateRepository for $impl_type {
            type RegistrationGateRepository = <$db_type as $crate::interfaces::repository::DependOnRegistrationGateRepository>::RegistrationGateRepository;
            fn registration_gate_repository(&self) -> &Self::RegistrationGateRepository {
                $crate::interfaces::repository::DependOnRegistrationGateRepository::registration_gate_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnRegistrationProtectionRepository for $impl_type {
            type RegistrationProtectionRepository = <$db_type as $crate::interfaces::repository::DependOnRegistrationProtectionRepository>::RegistrationProtectionRepository;
            fn registration_protection_repository(&self) -> &Self::RegistrationProtectionRepository {
                $crate::interfaces::repository::DependOnRegistrationProtectionRepository::registration_protection_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnWebhookDeliveryRepository for $impl_type {
            type WebhookDeliveryRepository = <$db_type as $crate::interfaces::repository::DependOnWebhookDeliveryRepository>::WebhookDeliveryRepository;
            fn webhook_delivery_repository(&self) -> &Self::WebhookDeliveryRepository {
                $crate::interfaces::repository::DependOnWebhookDeliveryRepository::webhook_delivery_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnProfileFollowRepository for $impl_type {
            type ProfileFollowRepository = <$db_type as $crate::interfaces::repository::DependOnProfileFollowRepository>::ProfileFollowRepository;
            fn profile_follow_repository(&self) -> &Self::ProfileFollowRepository {
                $crate::interfaces::repository::DependOnProfileFollowRepository::profile_follow_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnProfileBlockRepository for $impl_type {
            type ProfileBlockRepository = <$db_type as $crate::interfaces::repository::DependOnProfileBlockRepository>::ProfileBlockRepository;
            fn profile_block_repository(&self) -> &Self::ProfileBlockRepository {
                $crate::interfaces::repository::DependOnProfileBlockRepository::profile_block_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnInboundActivityRepository for $impl_type {
            type InboundActivityRepository = <$db_type as $crate::interfaces::repository::DependOnInboundActivityRepository>::InboundActivityRepository;
            fn inbound_activity_repository(&self) -> &Self::InboundActivityRepository {
                $crate::interfaces::repository::DependOnInboundActivityRepository::inbound_activity_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnProfileDeliveryEnqueuer for $impl_type {
            type ProfileDeliveryEnqueuer = <$db_type as $crate::interfaces::repository::DependOnProfileDeliveryEnqueuer>::ProfileDeliveryEnqueuer;
            fn profile_delivery_enqueuer(&self) -> &Self::ProfileDeliveryEnqueuer {
                $crate::interfaces::repository::DependOnProfileDeliveryEnqueuer::profile_delivery_enqueuer(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnProfileRelationshipLock for $impl_type {
            type ProfileRelationshipLock = <$db_type as $crate::interfaces::repository::DependOnProfileRelationshipLock>::ProfileRelationshipLock;
            fn profile_relationship_lock(&self) -> &Self::ProfileRelationshipLock {
                $crate::interfaces::repository::DependOnProfileRelationshipLock::profile_relationship_lock(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnProfileMuteRepository for $impl_type {
            type ProfileMuteRepository = <$db_type as $crate::interfaces::repository::DependOnProfileMuteRepository>::ProfileMuteRepository;
            fn profile_mute_repository(&self) -> &Self::ProfileMuteRepository {
                $crate::interfaces::repository::DependOnProfileMuteRepository::profile_mute_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnProfileRemoteActorCacheRepository for $impl_type {
            type ProfileRemoteActorCacheRepository = <$db_type as $crate::interfaces::repository::DependOnProfileRemoteActorCacheRepository>::ProfileRemoteActorCacheRepository;
            fn profile_remote_actor_cache_repository(&self) -> &Self::ProfileRemoteActorCacheRepository {
                $crate::interfaces::repository::DependOnProfileRemoteActorCacheRepository::profile_remote_actor_cache_repository(&self.$field)
            }
        }

        impl $crate::interfaces::repository::DependOnProfileDeliveryJobRepository for $impl_type {
            type ProfileDeliveryJobRepository = <$db_type as $crate::interfaces::repository::DependOnProfileDeliveryJobRepository>::ProfileDeliveryJobRepository;
            fn profile_delivery_job_repository(&self) -> &Self::ProfileDeliveryJobRepository {
                $crate::interfaces::repository::DependOnProfileDeliveryJobRepository::profile_delivery_job_repository(&self.$field)
            }
        }

    };
}
