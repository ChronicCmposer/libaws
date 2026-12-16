/*
 * cfn.h — CloudFormation request builder + response parser (spec §4, §6;
 * CONTRACT.md §core/cfn).
 *
 * Every operation is an AWS Query-protocol call (`POST /`, form-encoded body
 * with `Action` + `Version=2010-05-15`, XML response) issued through
 * core/aws's single HTTP seam. This module owns request shapes, XML parsing,
 * stack/change-set status mapping, error translation and bounded waiters; it
 * never owns credentials, transport or retry policy.
 *
 * Error model (CONTRACT.md): 0 on success, non-zero errno-style otherwise.
 * Local argument problems yield EINVAL. Errors returned by AWS are translated:
 *   ENOENT  stack/change set does not exist
 *   EEXIST  resource already exists
 *   EALREADY "No updates are to be performed" (an *empty change set* is a
 *           normal result, not an error — inspect change_count)
 *   EACCES  access denied
 *   EPERM   insufficient capabilities
 *   EBUSY   throttling that survived transport retries
 *   EIO     any other AWS API error
 *   ECANCELED  a waiter observed a terminal failure stack/change-set state
 * Transport-level codes from aws_request() are propagated unchanged.
 * Callers must classify any non-zero return from an AWS-bound call as the
 * spec's exit 2 (AWS API error), never as a usage error.
 *
 * Diagnostics (the AWS error code/message, waiter failure reason) go to
 * stderr only.
 */

#ifndef LIBAWS_CORE_CFN_CFN_H
#define LIBAWS_CORE_CFN_CFN_H

#include <stddef.h>

#include "libaws/aws.h"

#ifdef __cplusplus
extern "C" {
#endif

#define LIBAWS_CFN_STACK_NAME_MAX 129
#define LIBAWS_CFN_STACK_ID_MAX 512
#define LIBAWS_CFN_STATUS_REASON_MAX 2048
#define LIBAWS_CFN_DESCRIPTION_MAX 1024
#define LIBAWS_CFN_PARAMETER_KEY_MAX 256
#define LIBAWS_CFN_PARAMETER_VALUE_MAX 4096
#define LIBAWS_CFN_OUTPUT_KEY_MAX 256
#define LIBAWS_CFN_OUTPUT_VALUE_MAX 4096
#define LIBAWS_CFN_TAG_KEY_MAX 128
#define LIBAWS_CFN_TAG_VALUE_MAX 256
#define LIBAWS_CFN_CHANGE_SET_NAME_MAX 128
#define LIBAWS_CFN_CHANGE_SET_ID_MAX 512
#define LIBAWS_CFN_CHANGE_ACTION_MAX 16
#define LIBAWS_CFN_CHANGE_REPLACEMENT_MAX 16
#define LIBAWS_CFN_LOGICAL_ID_MAX 256
#define LIBAWS_CFN_PHYSICAL_ID_MAX 512
#define LIBAWS_CFN_RESOURCE_TYPE_MAX 256
#define LIBAWS_CFN_RESOURCE_STATUS_MAX 64
#define LIBAWS_CFN_EVENT_ID_MAX 64
#define LIBAWS_CFN_TIMESTAMP_MAX 40
#define LIBAWS_CFN_TEMPLATE_DEFAULT_MAX 4096
#define LIBAWS_CFN_TEMPLATE_TYPE_MAX 128
#define LIBAWS_CFN_CAPABILITY_NAME_MAX 64
#define LIBAWS_CFN_RESOURCE_TYPE_NAME_MAX 128

/* Capabilities accepted by CreateChangeSet (bit flags, OR-ed). */
#define LIBAWS_CFN_CAPABILITY_IAM 0x1u
#define LIBAWS_CFN_CAPABILITY_NAMED_IAM 0x2u
#define LIBAWS_CFN_CAPABILITY_AUTO_EXPAND 0x4u

/* Opaque client: an aws_ctx plus the request seam (fake in unit tests). */
typedef struct libaws_cfn_client libaws_cfn_client;

/*
 * Create/destroy a client bound to an initialized aws_ctx. `region` is passed
 * per operation (a project can target several regions with one client).
 * Returns 0, EINVAL or ENOMEM.
 */
int libaws_cfn_client_create(libaws_cfn_client **out, libaws_ctx *aws);
void libaws_cfn_client_destroy(libaws_cfn_client *client);

/* ------------------------------------------------------------------ status */

/* Stack status values mirrored from the CloudFormation API. */
typedef enum libaws_cfn_stack_status {
    LIBAWS_CFN_STACK_STATUS_UNKNOWN = 0,
    LIBAWS_CFN_STACK_STATUS_CREATE_IN_PROGRESS,
    LIBAWS_CFN_STACK_STATUS_CREATE_FAILED,
    LIBAWS_CFN_STACK_STATUS_CREATE_COMPLETE,
    LIBAWS_CFN_STACK_STATUS_ROLLBACK_IN_PROGRESS,
    LIBAWS_CFN_STACK_STATUS_ROLLBACK_FAILED,
    LIBAWS_CFN_STACK_STATUS_ROLLBACK_COMPLETE,
    LIBAWS_CFN_STACK_STATUS_DELETE_IN_PROGRESS,
    LIBAWS_CFN_STACK_STATUS_DELETE_FAILED,
    LIBAWS_CFN_STACK_STATUS_DELETE_COMPLETE,
    LIBAWS_CFN_STACK_STATUS_UPDATE_IN_PROGRESS,
    LIBAWS_CFN_STACK_STATUS_UPDATE_COMPLETE_CLEANUP_IN_PROGRESS,
    LIBAWS_CFN_STACK_STATUS_UPDATE_COMPLETE,
    LIBAWS_CFN_STACK_STATUS_UPDATE_FAILED,
    LIBAWS_CFN_STACK_STATUS_UPDATE_ROLLBACK_IN_PROGRESS,
    LIBAWS_CFN_STACK_STATUS_UPDATE_ROLLBACK_FAILED,
    LIBAWS_CFN_STACK_STATUS_UPDATE_ROLLBACK_COMPLETE_CLEANUP_IN_PROGRESS,
    LIBAWS_CFN_STACK_STATUS_UPDATE_ROLLBACK_COMPLETE,
    LIBAWS_CFN_STACK_STATUS_REVIEW_IN_PROGRESS,
    LIBAWS_CFN_STACK_STATUS_IMPORT_IN_PROGRESS,
    LIBAWS_CFN_STACK_STATUS_IMPORT_COMPLETE,
    LIBAWS_CFN_STACK_STATUS_IMPORT_ROLLBACK_IN_PROGRESS,
    LIBAWS_CFN_STACK_STATUS_IMPORT_ROLLBACK_FAILED,
    LIBAWS_CFN_STACK_STATUS_IMPORT_ROLLBACK_COMPLETE
} libaws_cfn_stack_status;

const char *libaws_cfn_stack_status_string(libaws_cfn_stack_status status);
/* Parse an API status token; *out = UNKNOWN when the token is not recognised
 * (a future AWS status must not crash the CLI). */
int libaws_cfn_stack_status_parse(const char *name, libaws_cfn_stack_status *out);
/* True for any *_IN_PROGRESS state (spec §4 "another operation in progress"). */
int libaws_cfn_stack_status_is_in_progress(libaws_cfn_stack_status status);
/* Spec §4 healthy/updatable set: CREATE_COMPLETE, UPDATE_COMPLETE,
 * UPDATE_ROLLBACK_COMPLETE. */
int libaws_cfn_stack_status_is_healthy(libaws_cfn_stack_status status);

typedef enum libaws_cfn_change_set_status {
    LIBAWS_CFN_CHANGE_SET_STATUS_UNKNOWN = 0,
    LIBAWS_CFN_CHANGE_SET_STATUS_CREATE_PENDING,
    LIBAWS_CFN_CHANGE_SET_STATUS_CREATE_IN_PROGRESS,
    LIBAWS_CFN_CHANGE_SET_STATUS_CREATE_COMPLETE,
    LIBAWS_CFN_CHANGE_SET_STATUS_DELETE_PENDING,
    LIBAWS_CFN_CHANGE_SET_STATUS_DELETE_IN_PROGRESS,
    LIBAWS_CFN_CHANGE_SET_STATUS_DELETE_COMPLETE,
    LIBAWS_CFN_CHANGE_SET_STATUS_DELETE_FAILED,
    LIBAWS_CFN_CHANGE_SET_STATUS_FAILED
} libaws_cfn_change_set_status;

typedef enum libaws_cfn_change_set_execution_status {
    LIBAWS_CFN_CHANGE_SET_EXECUTION_UNKNOWN = 0,
    LIBAWS_CFN_CHANGE_SET_EXECUTION_UNAVAILABLE,
    LIBAWS_CFN_CHANGE_SET_EXECUTION_AVAILABLE,
    LIBAWS_CFN_CHANGE_SET_EXECUTION_IN_PROGRESS,
    LIBAWS_CFN_CHANGE_SET_EXECUTION_COMPLETE,
    LIBAWS_CFN_CHANGE_SET_EXECUTION_FAILED,
    LIBAWS_CFN_CHANGE_SET_EXECUTION_OBSOLETE
} libaws_cfn_change_set_execution_status;

const char *libaws_cfn_change_set_status_string(libaws_cfn_change_set_status status);
int libaws_cfn_change_set_status_parse(const char *name, libaws_cfn_change_set_status *out);
const char *libaws_cfn_change_set_execution_status_string(
    libaws_cfn_change_set_execution_status status);
int libaws_cfn_change_set_execution_status_parse(
    const char *name, libaws_cfn_change_set_execution_status *out);

/* ------------------------------------------------------------------- types */

typedef struct libaws_cfn_parameter {
    char key[LIBAWS_CFN_PARAMETER_KEY_MAX];
    char value[LIBAWS_CFN_PARAMETER_VALUE_MAX];
    int use_previous_value; /* request-only; parsed responses leave it 0 */
} libaws_cfn_parameter;

typedef struct libaws_cfn_tag {
    char key[LIBAWS_CFN_TAG_KEY_MAX];
    char value[LIBAWS_CFN_TAG_VALUE_MAX];
} libaws_cfn_tag;

typedef struct libaws_cfn_output {
    char key[LIBAWS_CFN_OUTPUT_KEY_MAX];
    char value[LIBAWS_CFN_OUTPUT_VALUE_MAX];
    char description[LIBAWS_CFN_DESCRIPTION_MAX];
} libaws_cfn_output;

typedef struct libaws_cfn_stack {
    char stack_name[LIBAWS_CFN_STACK_NAME_MAX];
    char stack_id[LIBAWS_CFN_STACK_ID_MAX];
    libaws_cfn_stack_status status;
    char status_reason[LIBAWS_CFN_STATUS_REASON_MAX];
    libaws_cfn_parameter *parameters;
    size_t parameter_count;
    libaws_cfn_output *outputs;
    size_t output_count;
    libaws_cfn_tag *tags;
    size_t tag_count;
} libaws_cfn_stack;

typedef struct libaws_cfn_stack_list {
    libaws_cfn_stack *items;
    size_t count;
} libaws_cfn_stack_list;

void libaws_cfn_stack_list_free(libaws_cfn_stack_list *list);

/* Lookup helpers; return NULL when absent. */
const char *libaws_cfn_stack_output(const libaws_cfn_stack *stack, const char *key);
const char *libaws_cfn_stack_parameter(const libaws_cfn_stack *stack, const char *key);
const char *libaws_cfn_stack_tag(const libaws_cfn_stack *stack, const char *key);

/* ---------------------------------------------------------- describe stacks */

/*
 * DescribeStacks. `stack_name` NULL lists every stack in the region
 * (paginated); a name returns that stack or ENOENT. `out` is heap-owned and
 * must be released with cfn_stack_list_free().
 */
int libaws_cfn_describe_stacks(libaws_cfn_client *client, const char *region,
                        const char *stack_name, libaws_cfn_stack_list *out);

/* ------------------------------------------------------------- change sets */

typedef enum libaws_cfn_change_set_type {
    LIBAWS_CFN_CHANGE_SET_TYPE_CREATE = 1,
    LIBAWS_CFN_CHANGE_SET_TYPE_UPDATE = 2
} libaws_cfn_change_set_type;

typedef struct libaws_cfn_change_set_spec {
    const char *stack_name;       /* required */
    const char *change_set_name;  /* required */
    const char *template_body;    /* required: JSON or YAML text */
    libaws_cfn_change_set_type type;     /* CREATE or UPDATE */
    const libaws_cfn_parameter *parameters; /* may be NULL */
    size_t parameter_count;
    const libaws_cfn_tag *tags;          /* stack tags; may be NULL */
    size_t tag_count;
    const char *description;      /* optional */
    unsigned capabilities;        /* CFN_CAPABILITY_* flags */
} libaws_cfn_change_set_spec;

typedef struct libaws_cfn_change_set_result {
    char change_set_id[LIBAWS_CFN_CHANGE_SET_ID_MAX];
    char stack_id[LIBAWS_CFN_STACK_ID_MAX];
} libaws_cfn_change_set_result;

/*
 * CreateChangeSet — the create-or-update path used by provision and deploy.
 * For CFN_CHANGE_SET_TYPE_UPDATE when the stack does not exist use CREATE.
 * AWS returns asynchronously: poll with cfn_wait_for_change_set() before
 * describing/executing.
 */
int libaws_cfn_create_change_set(libaws_cfn_client *client, const char *region,
                          const libaws_cfn_change_set_spec *spec,
                          libaws_cfn_change_set_result *out);

typedef struct libaws_cfn_change {
    char action[LIBAWS_CFN_CHANGE_ACTION_MAX]; /* Add | Modify | Remove */
    char logical_resource_id[LIBAWS_CFN_LOGICAL_ID_MAX];
    char physical_resource_id[LIBAWS_CFN_PHYSICAL_ID_MAX];
    char resource_type[LIBAWS_CFN_RESOURCE_TYPE_MAX];
    char replacement[LIBAWS_CFN_CHANGE_REPLACEMENT_MAX]; /* True|False|Conditional */
} libaws_cfn_change;

typedef struct libaws_cfn_change_set {
    char change_set_id[LIBAWS_CFN_CHANGE_SET_ID_MAX];
    char change_set_name[LIBAWS_CFN_CHANGE_SET_NAME_MAX];
    char stack_id[LIBAWS_CFN_STACK_ID_MAX];
    char stack_name[LIBAWS_CFN_STACK_NAME_MAX];
    libaws_cfn_change_set_status status;
    char status_reason[LIBAWS_CFN_STATUS_REASON_MAX];
    libaws_cfn_change_set_execution_status execution_status;
    libaws_cfn_change *changes; /* all pages accumulated */
    size_t change_count; /* 0 == empty change set */
} libaws_cfn_change_set;

void libaws_cfn_change_set_free(libaws_cfn_change_set *change_set);

/* DescribeChangeSet, following NextToken so change_count is complete. */
int libaws_cfn_describe_change_set(libaws_cfn_client *client, const char *region,
                            const char *stack_name, const char *change_set_name,
                            libaws_cfn_change_set *out);

int libaws_cfn_execute_change_set(libaws_cfn_client *client, const char *region,
                           const char *stack_name, const char *change_set_name);

/* DeleteChangeSet; a change set that is already gone returns 0 (idempotent). */
int libaws_cfn_delete_change_set(libaws_cfn_client *client, const char *region,
                          const char *stack_name, const char *change_set_name);

/* -------------------------------------------------------- template summary */

typedef struct libaws_cfn_template_parameter {
    char key[LIBAWS_CFN_PARAMETER_KEY_MAX];
    char default_value[LIBAWS_CFN_TEMPLATE_DEFAULT_MAX];
    char parameter_type[LIBAWS_CFN_TEMPLATE_TYPE_MAX];
    char description[LIBAWS_CFN_DESCRIPTION_MAX];
    int no_echo;
} libaws_cfn_template_parameter;

typedef struct libaws_cfn_string_list {
    char **items;
    size_t count;
} libaws_cfn_string_list;

typedef struct libaws_cfn_template_summary {
    libaws_cfn_template_parameter *parameters;
    size_t parameter_count;
    libaws_cfn_string_list capabilities;
    libaws_cfn_string_list resource_types;
    char description[LIBAWS_CFN_DESCRIPTION_MAX];
} libaws_cfn_template_summary;

void libaws_cfn_template_summary_free(libaws_cfn_template_summary *summary);

/* GetTemplateSummary over an inline template body. */
int libaws_cfn_get_template_summary(libaws_cfn_client *client, const char *region,
                             const char *template_body,
                             libaws_cfn_template_summary *out);

/* -------------------------------------------------------------- operations */

/* DeleteStack; an already-absent stack returns 0 (idempotent teardown). */
int libaws_cfn_delete_stack(libaws_cfn_client *client, const char *region,
                     const char *stack_name);

typedef struct libaws_cfn_stack_resource {
    char logical_resource_id[LIBAWS_CFN_LOGICAL_ID_MAX];
    char physical_resource_id[LIBAWS_CFN_PHYSICAL_ID_MAX];
    char resource_type[LIBAWS_CFN_RESOURCE_TYPE_MAX];
    char resource_status[LIBAWS_CFN_RESOURCE_STATUS_MAX];
    char resource_status_reason[LIBAWS_CFN_STATUS_REASON_MAX];
} libaws_cfn_stack_resource;

typedef struct libaws_cfn_stack_resource_list {
    libaws_cfn_stack_resource *items;
    size_t count;
} libaws_cfn_stack_resource_list;

void libaws_cfn_stack_resource_list_free(libaws_cfn_stack_resource_list *list);

/* DescribeStackResources — e.g. count resources to classify REVIEW_IN_PROGRESS
 * and name resources after DELETE_FAILED. */
int libaws_cfn_describe_stack_resources(libaws_cfn_client *client, const char *region,
                                 const char *stack_name,
                                 libaws_cfn_stack_resource_list *out);

typedef struct libaws_cfn_event {
    char event_id[LIBAWS_CFN_EVENT_ID_MAX];
    char timestamp[LIBAWS_CFN_TIMESTAMP_MAX];
    char logical_resource_id[LIBAWS_CFN_LOGICAL_ID_MAX];
    char physical_resource_id[LIBAWS_CFN_PHYSICAL_ID_MAX];
    char resource_type[LIBAWS_CFN_RESOURCE_TYPE_MAX];
    char resource_status[LIBAWS_CFN_RESOURCE_STATUS_MAX];
    char resource_status_reason[LIBAWS_CFN_STATUS_REASON_MAX];
} libaws_cfn_event;

typedef struct libaws_cfn_event_list {
    libaws_cfn_event *items;
    size_t count;
} libaws_cfn_event_list;

void libaws_cfn_event_list_free(libaws_cfn_event_list *list);

/*
 * DescribeStackEvents, newest first (AWS order), following pages until
 * `max_events` entries are collected (0 = all pages, internally capped).
 */
int libaws_cfn_describe_stack_events(libaws_cfn_client *client, const char *region,
                              const char *stack_name, size_t max_events,
                              libaws_cfn_event_list *out);

/* ----------------------------------------------------------------- waiters */

typedef enum libaws_cfn_wait_operation {
    LIBAWS_CFN_WAIT_CREATE = 1,
    LIBAWS_CFN_WAIT_UPDATE = 2,
    LIBAWS_CFN_WAIT_DELETE = 3
} libaws_cfn_wait_operation;

/*
 * Poll DescribeStacks through aws_wait() until the operation's terminal state.
 * Returns 0 on success (including `*timed_out == 1` when attempts are
 * exhausted), ECANCELED when the stack reached a terminal *failure* status
 * (the status and reason are printed to stderr), or a transport/API error.
 * For CFN_WAIT_DELETE an already-absent stack counts as success.
 */
int libaws_cfn_wait_for_stack(libaws_cfn_client *client, const char *region,
                       const char *stack_name, libaws_cfn_wait_operation operation,
                       int attempts, int interval_sec, int *timed_out);

/*
 * Poll DescribeChangeSet until CREATE_COMPLETE. ECANCELED on FAILED or a
 * deleted change set, with status reason on stderr.
 *
 * AWS reports a change set with nothing to apply as FAILED with the fixed
 * reason "The submitted information didn't contain changes. ...". That is a
 * successful no-op, not an error: when `no_changes` is non-NULL it is set to 1
 * and the call returns 0. Any other FAILED reason keeps the ECANCELED path.
 * Passing NULL for `no_changes` preserves the historical behavior where every
 * FAILED change set is an error.
 */
int libaws_cfn_wait_for_change_set(libaws_cfn_client *client, const char *region,
                            const char *stack_name, const char *change_set_name,
                            int attempts, int interval_sec, int *timed_out,
                            int *no_changes);

#ifdef __cplusplus
}
#endif

#endif /* LIBAWS_CORE_CFN_CFN_H */
