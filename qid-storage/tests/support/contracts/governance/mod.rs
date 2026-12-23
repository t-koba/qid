//! Governance contracts: IGA records and ReBAC tuples.

use qid_core::models::{
    IgaAccessGrantRecord, IgaAccessRequestRecord, IgaAccessReviewCampaignRecord,
    IgaAccessReviewDecisionRecord, IgaApprovalRecord, IgaCertificationRecord, IgaFindingRecord,
    IgaJitPrivilegeGrantRecord, RelationshipTuple,
};
use qid_storage::prelude::*;

mod finding;
mod grant;
mod rebac;
mod request;
mod review;

#[allow(unused_imports)] // re-exported for `support::governance::*` consumers
pub use {finding::*, grant::*, rebac::*, request::*, review::*};
