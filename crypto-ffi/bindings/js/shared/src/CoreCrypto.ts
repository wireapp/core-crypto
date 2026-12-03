// Wire
// Copyright (C) 2022 Wire Swiss GmbH

// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// You should have received a copy of the GNU General Public License
// along with this program. If not, see http://www.gnu.org/licenses/.

export { CoreCrypto, type CredentialFindFilters } from "./CoreCryptoInstance";

export { X509CredentialAcquisition } from "./X509CredentialAcquisition";

export {
    BuildMetadata,
    Credential,
    MlsRatchetTreeType as RatchetTreeType,
    MlsGroupInfoEncryptionType as GroupInfoEncryptionType,
    DeviceStatus,
    CredentialType,
    WireIdentity,
    X509Identity,
    CipherSuite,
    CoreCryptoContext,
    CoreCryptoError,
    CoreCryptoError_Tags,
    E2eiError,
    E2eiError_Tags,
    MlsError,
    MlsError_Tags,
    MlsTransportError,
    ProteusError,
    ProteusError_Tags,
    proteusLastResortPrekeyIdFfi as proteusLastResortPrekeyId,
    LoggingError,
    LoggingError_Tags,
    EpochChangedReportingError,
    NewHistoryClientReportingError,
    EpochChangedReportingError_Tags,
    E2eiConversationState,
    cipherSuiteFromU16,
    cipherSuiteDefault,
    supportedCipherSuites,
    ClientId,
    DeserializedClientId,
    DeviceId,
    Uuid,
    Database,
    DatabaseKey,
    type MlsTransportData,
    migrateDatabaseKeyTypeToBytes,
    ExternalSender,
    GroupInfo,
    ConversationId,
    Welcome,
    SecretKey,
    setMaxLogLevel,
    buildMetadata,
    setLogger,
    version,
    type CoreCryptoLogger,
    type EpochObserver,
    type HistoryObserver,
    type CommitBundle,
    type GroupInfoBundle,
    type HistorySecret,
    CredentialRef,
    DecryptedMessage,
    DecryptionOutcome,
    DeferralReason,
    RejectionReason,
    CoreCryptoLogLevel,
    ProteusAutoPrekeyBundle,
    KeyPackage,
    KeyPackageRef,
    SignatureScheme,
    PkiEnvironment,
    type PkiEnvironmentHooks,
    PkiEnvironmentHooksError,
    HttpHeader,
    HttpResponse,
    HttpMethod,
    X509CredentialAcquisitionConfiguration,
    type Timestamp,
    TargetedMessagePolicy,
    type MlsTransport,
} from "#core-crypto-ffi";
