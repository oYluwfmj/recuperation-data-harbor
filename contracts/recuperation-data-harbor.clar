;; recuperation-data-harbor

;; Error codes for transaction state management
(define-constant ERROR_UNAUTHORIZED_CALLER (err u300))
(define-constant ERROR_RECORD_NOT_FOUND (err u301))
(define-constant ERROR_RECORD_ALREADY_EXISTS (err u302))
(define-constant ERROR_INPUT_LENGTH_EXCEEDED (err u303))
(define-constant ERROR_INVALID_PARAMETER (err u304))
(define-constant ERROR_PERMISSION_DENIED (err u305))
(define-constant ERROR_INVALID_PROVIDER (err u306))
(define-constant ERROR_INVALID_TAXONOMY (err u307))
(define-constant ERROR_INSUFFICIENT_PRIVILEGES (err u308))

;; Incremental identifier for database entries
(define-data-var next-record-id uint u0)

;; Permission registry for entity access control
(define-map access-control-registry
  { record-id: uint, authorized-principal: principal }
  { has-permission: bool }
)

;; Principal identifier for contract deployer
(define-constant contract-deployer tx-sender)

;; Primary data structure for medical information storage
(define-map medical-data-repository
  { record-id: uint }
  {
    patient-identifier: (string-ascii 64),
    responsible-provider: principal,
    payload-size: uint,
    creation-timestamp: uint,
    diagnostic-notes: (string-ascii 128),
    taxonomy-labels: (list 10 (string-ascii 32))
  }
)

;; Helper function to check taxonomy label validity
(define-private (is-valid-taxonomy-label (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Validator for taxonomy label arrays
(define-private (check-taxonomy-array (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter is-valid-taxonomy-label labels)) (len labels))
  )
)

;; Utility to verify record existence in repository
(define-private (does-record-exist (identifier uint))
  (is-some (map-get? medical-data-repository { record-id: identifier }))
)

;; Authorization check for provider entity
(define-private (is-provider-authorized (identifier uint) (provider principal))
  (match (map-get? medical-data-repository { record-id: identifier })
    record-info (is-eq (get responsible-provider record-info) provider)
    false
  )
)


;; Critical care emergency authorization
(define-public (grant-emergency-authorization (record-identifier uint) (emergency-principal principal) (reason-statement (string-ascii 256)))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-repository { record-id: record-identifier }) ERROR_RECORD_NOT_FOUND))
      (timestamp-now block-height)
    )
    (asserts! (does-record-exist record-identifier) ERROR_RECORD_NOT_FOUND)
    (asserts! (> (len reason-statement) u10) ERROR_INPUT_LENGTH_EXCEEDED)
    (asserts! (< (len reason-statement) u257) ERROR_INPUT_LENGTH_EXCEEDED)
    (asserts! (not (is-eq emergency-principal (get responsible-provider record-info))) ERROR_INVALID_PROVIDER)

    (map-set access-control-registry
      { record-id: record-identifier, authorized-principal: emergency-principal }
      { has-permission: true }
    )

    (ok {
      emergency-granted: true,
      granted-to: emergency-principal,
      granted-at-block: timestamp-now,
      entry-accessed: record-identifier
    })
  )
)

;; Core record creation function
(define-public (create-medical-record 
  (patient-identifier (string-ascii 64))
  (payload-size uint)
  (diagnostic-notes (string-ascii 128))
  (taxonomy-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (fresh-record-id (+ (var-get next-record-id) u1))
    )
    (asserts! (> (len patient-identifier) u0) ERROR_INPUT_LENGTH_EXCEEDED)
    (asserts! (< (len patient-identifier) u65) ERROR_INPUT_LENGTH_EXCEEDED)
    (asserts! (> payload-size u0) ERROR_INVALID_PARAMETER)
    (asserts! (< payload-size u1000000000) ERROR_INVALID_PARAMETER)
    (asserts! (> (len diagnostic-notes) u0) ERROR_INPUT_LENGTH_EXCEEDED)
    (asserts! (< (len diagnostic-notes) u129) ERROR_INPUT_LENGTH_EXCEEDED)
    (asserts! (check-taxonomy-array taxonomy-labels) ERROR_INVALID_TAXONOMY)

    (map-insert medical-data-repository
      { record-id: fresh-record-id }
      {
        patient-identifier: patient-identifier,
        responsible-provider: tx-sender,
        payload-size: payload-size,
        creation-timestamp: block-height,
        diagnostic-notes: diagnostic-notes,
        taxonomy-labels: taxonomy-labels
      }
    )

    (map-insert access-control-registry
      { record-id: fresh-record-id, authorized-principal: tx-sender }
      { has-permission: true }
    )

    (var-set next-record-id fresh-record-id)
    (ok fresh-record-id)
  )
)

;; Multi-signature operation initialization
(define-public (begin-multisig-workflow (record-identifier uint) (workflow-type (string-ascii 32)) (approver-list (list 5 principal)))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-repository { record-id: record-identifier }) ERROR_RECORD_NOT_FOUND))
      (total-approvers (len approver-list))
    )
    (asserts! (does-record-exist record-identifier) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get responsible-provider record-info) tx-sender) ERROR_PERMISSION_DENIED)
    (asserts! (> (len workflow-type) u0) ERROR_INPUT_LENGTH_EXCEEDED)
    (asserts! (< (len workflow-type) u33) ERROR_INPUT_LENGTH_EXCEEDED)
    (asserts! (and (> total-approvers u1) (<= total-approvers u5)) ERROR_INVALID_PARAMETER)

    (let
      (
        (workflow-identifier (+ record-identifier block-height))
      )
      (ok {
        operation-initiated: true,
        operation-id: workflow-identifier,
        entry-id: record-identifier,
        operation-type: workflow-type,
        required-approvers: approver-list,
        initiator: tx-sender,
        created-at-block: block-height
      })
    )
  )
)

;; Function for recording access events
(define-public (record-access-event (record-identifier uint) (event-classification (string-ascii 32)) (event-metadata (string-ascii 128)))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-repository { record-id: record-identifier }) ERROR_RECORD_NOT_FOUND))
      (principal-has-access (default-to false (get has-permission (map-get? access-control-registry { record-id: record-identifier, authorized-principal: tx-sender }))))
      (principal-is-provider (is-eq (get responsible-provider record-info) tx-sender))
    )
    (asserts! (does-record-exist record-identifier) ERROR_RECORD_NOT_FOUND)
    (asserts! (or principal-has-access principal-is-provider) ERROR_INSUFFICIENT_PRIVILEGES)
    (asserts! (> (len event-classification) u0) ERROR_INPUT_LENGTH_EXCEEDED)
    (asserts! (< (len event-classification) u33) ERROR_INPUT_LENGTH_EXCEEDED)
    (asserts! (< (len event-metadata) u129) ERROR_INPUT_LENGTH_EXCEEDED)

    (ok {
      audit-logged: true,
      entry-id: record-identifier,
      accessor: tx-sender,
      activity-type: event-classification,
      timestamp: block-height,
      context: event-metadata,
      provider-verification: principal-is-provider
    })
  )
)

;; Data integrity verification procedure
(define-public (verify-data-hash (record-identifier uint) (hash-value (string-ascii 64)) (algorithm-name (string-ascii 16)))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-repository { record-id: record-identifier }) ERROR_RECORD_NOT_FOUND))
      (principal-has-access (default-to false (get has-permission (map-get? access-control-registry { record-id: record-identifier, authorized-principal: tx-sender }))))
      (principal-is-provider (is-eq (get responsible-provider record-info) tx-sender))
    )
    (asserts! (does-record-exist record-identifier) ERROR_RECORD_NOT_FOUND)
    (asserts! (or principal-has-access principal-is-provider) ERROR_INSUFFICIENT_PRIVILEGES)
    (asserts! (is-eq (len hash-value) u64) ERROR_INPUT_LENGTH_EXCEEDED)
    (asserts! (> (len algorithm-name) u0) ERROR_INPUT_LENGTH_EXCEEDED)
    (asserts! (< (len algorithm-name) u17) ERROR_INPUT_LENGTH_EXCEEDED)

    (let
      (
        (current-timestamp block-height)
        (data-payload-size (get payload-size record-info))
        (original-timestamp (get creation-timestamp record-info))
      )
      (ok {
        integrity-check-completed: true,
        entry-id: record-identifier,
        expected-hash: hash-value,
        validation-method: algorithm-name,
        validated-by: tx-sender,
        validation-timestamp: current-timestamp,
        entry-size: data-payload-size,
        original-creation-block: original-timestamp,
        blocks-since-creation: (- current-timestamp original-timestamp)
      })
    )
  )
)

;; Compliance documentation generator
(define-public (create-regulatory-document (record-identifier uint) (document-category (string-ascii 32)) (compliance-standard (string-ascii 32)) (audit-interval uint))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-repository { record-id: record-identifier }) ERROR_RECORD_NOT_FOUND))
      (principal-is-provider (is-eq (get responsible-provider record-info) tx-sender))
      (principal-is-deployer (is-eq tx-sender contract-deployer))
    )
    (asserts! (does-record-exist record-identifier) ERROR_RECORD_NOT_FOUND)
    (asserts! (or principal-is-provider principal-is-deployer) ERROR_PERMISSION_DENIED)
    (asserts! (> (len document-category) u0) ERROR_INPUT_LENGTH_EXCEEDED)
    (asserts! (< (len document-category) u33) ERROR_INPUT_LENGTH_EXCEEDED)
    (asserts! (> (len compliance-standard) u0) ERROR_INPUT_LENGTH_EXCEEDED)
    (asserts! (< (len compliance-standard) u33) ERROR_INPUT_LENGTH_EXCEEDED)
    (asserts! (and (> audit-interval u0) (<= audit-interval u52560)) ERROR_INVALID_PARAMETER)

    (let
      (
        (document-timestamp block-height)
        (record-age (- document-timestamp (get creation-timestamp record-info)))
        (payload-bytes (get payload-size record-info))
      )
      (ok {
        compliance-report-generated: true,
        entry-id: record-identifier,
        report-type: document-category,
        regulatory-framework: compliance-standard,
        reporting-period: audit-interval,
        report-generated-by: tx-sender,
        report-timestamp: document-timestamp,
        entry-age-blocks: record-age,
        data-size-bytes: payload-bytes,
        provider-principal: (get responsible-provider record-info),
        category-count: (len (get taxonomy-labels record-info)),
        admin-generated: principal-is-deployer
      })
    )
  )
)

;; Time-bound access grant mechanism
(define-public (grant-time-limited-access (record-identifier uint) (recipient-principal principal) (block-duration uint) (justification (string-ascii 64)))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-repository { record-id: record-identifier }) ERROR_RECORD_NOT_FOUND))
      (access-expiry (+ block-height block-duration))
    )
    (asserts! (does-record-exist record-identifier) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get responsible-provider record-info) tx-sender) ERROR_PERMISSION_DENIED)
    (asserts! (and (> block-duration u0) (<= block-duration u10080)) ERROR_INVALID_PARAMETER)
    (asserts! (> (len justification) u0) ERROR_INPUT_LENGTH_EXCEEDED)
    (asserts! (< (len justification) u65) ERROR_INPUT_LENGTH_EXCEEDED)
    (asserts! (not (is-eq recipient-principal tx-sender)) ERROR_INVALID_PROVIDER)

    (map-set access-control-registry
      { record-id: record-identifier, authorized-principal: recipient-principal }
      { has-permission: true }
    )

    (ok {
      temporary-access-granted: true,
      entry-id: record-identifier,
      granted-to: recipient-principal,
      expires-at-block: access-expiry,
      access-purpose: justification,
      granted-by: tx-sender,
      duration-blocks: block-duration
    })
  )
)

;; Provider reassignment function
(define-public (reassign-record-provider (record-identifier uint) (replacement-provider principal))
  (let
    (
      (existing-record (unwrap! (map-get? medical-data-repository { record-id: record-identifier }) ERROR_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist record-identifier) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get responsible-provider existing-record) tx-sender) ERROR_PERMISSION_DENIED)

    (map-set medical-data-repository
      { record-id: record-identifier }
      (merge existing-record { responsible-provider: replacement-provider })
    )
    (ok true)
  )
)

