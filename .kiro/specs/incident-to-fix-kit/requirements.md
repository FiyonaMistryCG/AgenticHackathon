# Requirements Document

## Introduction

Incident-to-Fix is a reusable, governed Agentic AI kit for .NET/Azure services, built for the Capgemini Global Agentic Engineering Hackathon 2026. Engineering teams lose significant time triaging production issues by manually correlating logs, distributed traces, dead-lettered messages, and recent code changes across multiple tools. This slows recovery (MTTR), concentrates knowledge in a few experts, and is getting worse as AI-generated code increases review and debugging load. Sensitive data in logs (PHI/PII) also prevents teams from safely using AI assistants for this work.

The kit is delivered as an APM (Agent Package Manager) package containing an orchestrator agent, specialist sub-agents (log/trace analyst, dead-letter inspector, change correlator, fix drafter), a packaged RCA triage playbook skill, prompts, and a sensitive-data masking pre-processing hook. Given an alert or ticket, the kit produces a structured root-cause summary, a draft fix with tests as a pull request, and an audit trail, gated by a mandatory human approval step. The kit runs offline against mock adapters and a synthetic sample application with seeded incidents, with pluggable adapters for real services (Azure Monitor/Application Insights, Azure Service Bus, Azure DevOps/GitHub). An evaluation harness measures triage time, an MTTR proxy, first-fix accuracy, and masking effectiveness to provide evidence for the jury.

The kit maps to the ER&D Software Engineering capability and is marked as Transversal, with an optional Life Sciences/regulated-domain angle enabled by PHI masking.

## Glossary

- **Kit**: The complete Incident-to-Fix deliverable, comprising the APM_Package, the Sample_App, the Synthetic_Dataset, the Evaluation_Harness, and the README.
- **APM_Package**: The distributable package that follows the structure defined at artifacts.engine.capgemini.com/help/publish and contains Agent Definitions, Skills, Prompts, and Hooks.
- **APM_Installer**: The APM installation command, including its post-install verification step, that installs the APM_Package into a workspace.
- **Package_Manifest**: The metadata file of the APM_Package that declares name, version, description, capability mapping, industry applicability, contained artifacts, and dependencies.
- **Orchestrator**: The top-level agent that accepts an Incident_Input, coordinates the Specialist_Agents, assembles the RCA_Report, and drives the workflow to the Approval_Gate.
- **Specialist_Agent**: Any one of the Log_Trace_Analyst, DLQ_Inspector, Change_Correlator, or Fix_Drafter.
- **Log_Trace_Analyst**: The sub-agent that analyses application logs and OpenTelemetry traces for an incident.
- **DLQ_Inspector**: The sub-agent that inspects dead-lettered messages (for example Azure Service Bus dead-letter queue messages) related to an incident.
- **Change_Correlator**: The sub-agent that maps an observed failure to recent commits and code changes.
- **Fix_Drafter**: The sub-agent that produces a Draft_Fix and accompanying tests for the identified root cause.
- **RCA_Skill**: The packaged skill that encodes the team's triage playbook (triage steps, hypotheses, evidence rules, and output format) used by the Orchestrator and Specialist_Agents.
- **Prompt_Set**: The collection of reusable prompts included in the APM_Package for invoking the Orchestrator and Specialist_Agents.
- **Masking_Hook**: The pre-processing hook that detects and masks Sensitive_Data in all content before the content is sent to a Foundation_Model.
- **Sensitive_Data**: Personally identifiable information (PII), protected health information (PHI), secrets, credentials, and tokens appearing in incident artefacts. Includes at minimum: person names, email addresses, phone numbers, postal addresses, dates of birth, national identifiers, medical record numbers, IP addresses, connection strings, API keys, bearer tokens, and passwords.
- **Mask_Token**: A deterministic placeholder (for example `<EMAIL_1>`) that replaces one Sensitive_Data value, preserving the category and the consistency of repeated values within one Incident_Run.
- **Foundation_Model**: The large language model used by the agents to reason over masked content.
- **Incident_Input**: An alert payload or ticket describing a production issue, containing at minimum an identifier, a timestamp, a service name, and a description.
- **Incident_Run**: One end-to-end execution of the Kit for a single Incident_Input, identified by a unique run identifier.
- **Evidence_Item**: A single piece of supporting data (log line, trace span, DLQ message, or commit) cited in an RCA_Report, with a reference to the source artefact.
- **RCA_Report**: The structured root-cause summary produced for an Incident_Run, conforming to the RCA_Schema.
- **RCA_Schema**: The machine-readable JSON schema that defines the required fields of an RCA_Report.
- **Confidence_Score**: A number between 0.0 and 1.0 in the RCA_Report expressing the Orchestrator's confidence in the stated root cause.
- **Draft_Fix**: The proposed code change and associated tests produced by the Fix_Drafter.
- **Draft_PR**: A pull request in draft state that contains the Draft_Fix, links to the RCA_Report, and is opened against the Sample_App repository or a configured target repository.
- **Approval_Gate**: The mandatory human-in-the-loop step at which a Human_Approver approves, rejects, or requests changes to the RCA_Report and Draft_Fix before any Draft_PR is published.
- **Human_Approver**: A person authorised to make decisions at the Approval_Gate.
- **Audit_Trail**: The append-only record of all actions, agent invocations, tool calls, masked model inputs, model outputs, and approval decisions for an Incident_Run.
- **Adapter**: A pluggable component that provides access to one data source or target system (logs/traces, message broker, source control, pull request host).
- **Mock_Adapter**: An Adapter that reads from or writes to the Synthetic_Dataset and local file system without network access or credentials.
- **Real_Adapter**: An Adapter that connects to a live service such as Azure Monitor/Application Insights, Azure Service Bus, Azure DevOps, or GitHub.
- **Sample_App**: The synthetic .NET/Azure-style sample application used for demonstration and evaluation.
- **Seeded_Incident**: A deliberately introduced defect in the Sample_App with a known ground-truth root cause, culprit commit, and reference fix.
- **Synthetic_Dataset**: The fictional logs, OpenTelemetry traces, DLQ messages, git history, and incident inputs generated for the Seeded_Incidents, containing only synthetic Sensitive_Data.
- **Evaluation_Harness**: The tool that executes the Kit against Seeded_Incidents and computes the Evaluation_Metrics.
- **Evaluation_Metrics**: Triage time, MTTR proxy, first-fix accuracy, root-cause accuracy, and masking effectiveness, as defined in Requirement 12.
- **Baseline_Measurement**: Recorded triage time and time-to-fix for each Seeded_Incident when performed manually without the Kit, used for comparison.
- **README**: The mandatory README.md file of the APM_Package.
- **External_Factor**: A cause of failure outside the Kit's control, limited to network connectivity failure, unavailability of the Foundation_Model endpoint, and unavailability of an externally hosted mock or third-party service.

## Requirements

### Requirement 1: APM Package Structure and Publishing

**User Story:** As a hackathon participant, I want the kit packaged as a compliant APM package, so that it can be published to the Capgemini Agentic AI Artifacts repository and adopted by other teams.

#### Acceptance Criteria

1. THE APM_Package SHALL follow the directory and file structure defined at artifacts.engine.capgemini.com/help/publish.
2. THE APM_Package SHALL contain the Agent Definitions for the Orchestrator, Log_Trace_Analyst, DLQ_Inspector, Change_Correlator, and Fix_Drafter.
3. THE APM_Package SHALL contain the RCA_Skill, the Prompt_Set, and the Masking_Hook.
4. THE Package_Manifest SHALL declare the package name, semantic version, description, author team, licence, list of contained artifacts, and dependencies.
5. THE Package_Manifest SHALL map the APM_Package to the ER&D Software Engineering capability.
6. THE Package_Manifest SHALL mark the APM_Package industry applicability as Transversal and SHALL list Life Sciences as an optional regulated-domain applicability.
7. WHEN the APM_Package is installed into an empty workspace using the APM_Installer, THE APM_Package SHALL make all Agent Definitions, Skills, Prompts, and Hooks available without manual file copying.
8. WHEN the APM_Installer completes file installation, THE APM_Installer SHALL run a post-install verification step that checks the availability of every Agent Definition, Skill, Prompt, and Hook declared in the Package_Manifest.
9. WHEN the post-install verification step confirms that every declared artifact is available, THE APM_Installer SHALL report the installation as successful.
10. IF the post-install verification step finds one or more declared artifacts unavailable, THEN THE APM_Installer SHALL report the installation as failed and SHALL list the name and path of each unavailable artifact.
11. IF the Package_Manifest references an artifact file that is absent from the APM_Package, THEN THE package validation stepue SHALL fail and SHALL report the missing artifact path.

### Requirement 2: Incident Intake and Orchestration

**User Story:** As an on-call engineer, I want to hand an alert or ticket to a single orchestrator agent, so that triage starts immediately without me correlating tools manually.

#### Acceptance Criteria

1. WHEN an Incident_Input is submitted, THE Orchestrator SHALL create an Incident_Run with a unique run identifier and record the start timestamp in the Audit_Trail.
2. IF an Incident_Input lacks an identifier, timestamp, service name, or description, THEN THE Orchestrator SHALL reject the Incident_Input and return an error message listing each missing field.
3. THE Orchestrator SHALL accept Incident_Input in both alert-payload JSON format and ticket Markdown/text format.
4. WHEN an Incident_Run is created, THE Orchestrator SHALL apply the RCA_Skill playbook to determine the time window, affected services, and correlation identifiers to investigate.
5. WHEN the investigation scope is determined, THE Orchestrator SHALL dispatch the Log_Trace_Analyst, DLQ_Inspector, and Change_Correlator with the investigation scope.
6. WHEN all dispatched Specialist_Agents have returned findings, THE Orchestrator SHALL synthesise the findings into an RCA_Report.
7. IF a Specialist_Agent fails or exceeds a configurable timeout (default 120 seconds), THEN THE Orchestrator SHALL record the failure in the Audit_Trail, continue with the remaining findings, and mark the affected evidence category as unavailable in the RCA_Report.
8. WHEN the RCA_Report Confidence_Score is at or above a configurable threshold (default 0.6), THE Orchestrator SHALL dispatch the Fix_Drafter with the RCA_Report.
9. IF the RCA_Report Confidence_Score is below the configured threshold, THEN THE Orchestrator SHALL skip the Fix_Drafter and present the RCA_Report at the Approval_Gate with a recommendation for manual investigation.

### Requirement 3: Log and Trace Analysis

**User Story:** As an on-call engineer, I want logs and OpenTelemetry traces analysed automatically, so that I can see the failing operation and error signature without searching dashboards.

#### Acceptance Criteria

1. WHEN dispatched with an investigation scope, THE Log_Trace_Analyst SHALL retrieve logs and OpenTelemetry traces for the scoped services and time window through the configured Adapter.
2. THE Log_Trace_Analyst SHALL group retrieved error log entries by error signature (exception type, normalised message, and originating component) and report the count per signature.
3. WHEN a trace containing an error span is found, THE Log_Trace_Analyst SHALL identify the first failing span in the trace and report the service, operation name, span identifier, and status description.
4. THE Log_Trace_Analyst SHALL correlate log entries to traces using trace identifiers and span identifiers.
5. THE Log_Trace_Analyst SHALL return each finding with at least one Evidence_Item referencing the source log entry or span.
6. IF no logs or traces exist for the investigation scope, THEN THE Log_Trace_Analyst SHALL return an empty finding set with the reason "no telemetry in scope".

### Requirement 4: Dead-Letter Message Inspection

**User Story:** As an on-call engineer, I want dead-lettered messages inspected and linked to the incident, so that I understand which messages failed and why.

#### Acceptance Criteria

1. WHEN dispatched with an investigation scope, THE DLQ_Inspector SHALL retrieve dead-lettered messages for the scoped queues or subscriptions and time window through the configured Adapter.
2. THE DLQ_Inspector SHALL report, for each group of dead-lettered messages, the dead-letter reason, the dead-letter error description, the message count, and the delivery count range.
3. THE DLQ_Inspector SHALL correlate dead-lettered messages to traces using the correlation identifier or trace context present in message properties.
4. WHEN dead-lettered message bodies fail schema validation against the expected message contract, THE DLQ_Inspector SHALL report the failing fields as a finding.
5. THE DLQ_Inspector SHALL operate in read-only mode and SHALL leave all messages in the dead-letter queue unchanged.
6. IF no dead-lettered messages exist for the investigation scope, THEN THE DLQ_Inspector SHALL return an empty finding set with the reason "no dead-lettered messages in scope".

### Requirement 5: Change Correlation

**User Story:** As an on-call engineer, I want the failure mapped to recent commits, so that I can quickly identify the change that most likely introduced the problem.

#### Acceptance Criteria

1. WHEN dispatched with an investigation scope, THE Change_Correlator SHALL retrieve commits to the affected services within a configurable look-back window (default 7 days) before the incident timestamp through the configured Adapter.
2. THE Change_Correlator SHALL rank candidate commits by relevance using the overlap between changed files or symbols and the components, stack frames, or operations named in the Log_Trace_Analyst and DLQ_Inspector findings.
3. THE Change_Correlator SHALL return up to a configurable number (default 5) of ranked candidate commits, each with commit identifier, author alias, timestamp, changed files, and a rationale.
4. THE Change_Correlator SHALL include the commit diff excerpts relevant to the rationale as Evidence_Items.
5. IF no commit in the look-back window has changed files or symbols overlapping with the Log_Trace_Analyst or DLQ_Inspector findings, THEN THE Change_Correlator SHALL return an empty candidate list with the reason "no changes in look-back window", including when uncorrelated commits exist in the look-back window.
6. THE Change_Correlator SHALL include in the candidate list only commits whose changed files or symbols overlap with the Log_Trace_Analyst or DLQ_Inspector findings.

### Requirement 6: RCA Triage Playbook Skill

**User Story:** As an engineering lead, I want our triage playbook encoded as a reusable skill, so that every incident is triaged consistently without depending on a few experts.

#### Acceptance Criteria

1. THE RCA_Skill SHALL define the ordered triage steps: scope determination, evidence collection, hypothesis generation, hypothesis validation against evidence, root-cause selection, and fix recommendation.
2. THE RCA_Skill SHALL define the failure categories used for classification, including at minimum: code defect, configuration error, dependency failure, message contract mismatch, resource exhaustion, and unknown.
3. THE RCA_Skill SHALL require that each stated root cause cite at least two Evidence_Items from at least one evidence category.
4. THE RCA_Skill SHALL require the Orchestrator to list at least one alternative hypothesis considered and the reason the alternative was rejected.
5. WHERE a team provides a custom playbook extension file, THE RCA_Skill SHALL incorporate the additional triage steps and failure categories from the extension file.
6. THE RCA_Skill SHALL include instructions, reference examples, and the RCA_Schema as packaged resources.

### Requirement 7: Structured RCA Output

**User Story:** As an on-call engineer, I want a structured root-cause summary, so that I can review the conclusion and evidence in a consistent format and feed it into other tools.

#### Acceptance Criteria

1. THE Orchestrator SHALL produce every RCA_Report as a JSON document conforming to the RCA_Schema and as a human-readable Markdown rendering.
2. THE RCA_Schema SHALL require the fields: run identifier, incident identifier, summary, failure category, root cause statement, affected components, timeline, Evidence_Items, alternative hypotheses, Confidence_Score, suspected commits, recommended fix, and unavailable evidence categories.
3. IF a generated RCA_Report fails validation against the RCA_Schema, THEN THE Orchestrator SHALL regenerate the RCA_Report up to 2 additional times.
4. IF the RCA_Report still fails validation against the RCA_Schema after 2 regenerations, THEN THE Orchestrator SHALL record the validation errors in the Audit_Trail.
5. IF the RCA_Report still fails validation against the RCA_Schema after 2 regenerations, THEN THE Orchestrator SHALL present the partial RCA_Report at the Approval_Gate marked as invalid, independently of whether recording the validation errors in the Audit_Trail succeeds.
6. FOR ALL valid RCA_Report objects, serialising to JSON then parsing then serialising SHALL produce an identical JSON document (round-trip property).
7. THE Markdown renderer SHALL include every field of the RCA_Report JSON document in the Markdown rendering.
8. THE Orchestrator SHALL reference each Evidence_Item in the RCA_Report by source type and source identifier that resolve to an artefact in the Synthetic_Dataset or configured data source.

### Requirement 8: Sensitive Data Masking Hook

**User Story:** As a compliance officer in a regulated domain, I want sensitive data masked before anything reaches the model, so that teams can use AI assistants for triage without exposing PII, PHI, or secrets.

#### Acceptance Criteria

1. WHEN any content is about to be sent to the Foundation_Model, THE Masking_Hook SHALL process the content and replace each detected Sensitive_Data value with a Mask_Token before transmission.
2. THE Masking_Hook SHALL detect each Sensitive_Data category listed in the Glossary.
3. WHILE processing content for one Incident_Run, THE Masking_Hook SHALL map identical Sensitive_Data values to the identical Mask_Token.
4. THE Masking_Hook SHALL preserve non-sensitive content, including trace identifiers, span identifiers, correlation identifiers, exception types, stack frames, and commit identifiers, unchanged.
5. FOR ALL content inputs, applying the Masking_Hook to already-masked content SHALL produce content identical to the already-masked content (idempotence property).
6. THE Masking_Hook SHALL store the mapping between Mask_Tokens and original values only in local process memory or a local encrypted store, and SHALL exclude the mapping from Foundation_Model inputs, the Audit_Trail, the RCA_Report, and the Draft_PR.
7. IF the Masking_Hook fails to process content, THEN THE Orchestrator SHALL block transmission of that content to the Foundation_Model.
8. IF the Masking_Hook fails to process content, THEN THE Orchestrator SHALL halt the entire Incident_Run immediately and dispatch no further Specialist_Agent or Foundation_Model invocations for that Incident_Run.
9. IF the Masking_Hook fails to process content, THEN THE Orchestrator SHALL record the Masking_Hook failure and the Incident_Run halt in the Audit_Trail.
10. WHERE a team provides custom masking rules (additional patterns or allow-list entries), THE Masking_Hook SHALL apply the custom rules in addition to the built-in rules.
11. THE Masking_Hook SHALL record in the Audit_Trail the count of masked values per Sensitive_Data category for each model invocation.

### Requirement 9: Draft Fix and Pull Request

**User Story:** As a developer, I want a draft fix with tests delivered as a pull request, so that I can start from a reviewed, testable change instead of a blank page.

#### Acceptance Criteria

1. WHEN dispatched with an RCA_Report, THE Fix_Drafter SHALL produce a Draft_Fix containing the code change and at least one new or updated automated test that reproduces the failure described in the RCA_Report.
2. WHEN a Draft_Fix is produced, THE Fix_Drafter SHALL build the target solution and run the test suite in a local isolated working copy and record the build result and test results in the Audit_Trail.
3. THE Fix_Drafter SHALL verify that the new reproduction test fails without the code change and passes with the code change, and SHALL record both results.
4. IF the build fails or any test fails with the Draft_Fix applied, THEN THE Fix_Drafter SHALL attempt revision up to a configurable limit (default 2 attempts) and, after the limit, SHALL mark the Draft_Fix as unverified with the failing output attached.
5. THE Fix_Drafter SHALL restrict the Draft_Fix to files within the affected components named in the RCA_Report.
6. WHEN the Human_Approver approves the Draft_Fix at the Approval_Gate, THE Kit SHALL open a Draft_PR on a new branch whose description contains the RCA_Report Markdown rendering, test results, verification status, and the Incident_Run identifier.
7. THE Kit SHALL open every pull request in draft state and SHALL leave the merge decision to human reviewers.

### Requirement 10: Mandatory Human Approval Gate

**User Story:** As an engineering manager, I want a mandatory human approval step, so that no AI-generated change reaches the codebase without accountable human review.

#### Acceptance Criteria

1. WHEN an RCA_Report is ready, THE Orchestrator SHALL pause the Incident_Run at the Approval_Gate and present the RCA_Report, the Draft_Fix diff, test results, and Confidence_Score to the Human_Approver.
2. WHILE an Incident_Run is paused at the Approval_Gate, THE Kit SHALL hold all write actions to external systems, including branch creation, pull request creation, and ticket updates.
3. THE Approval_Gate SHALL accept exactly one of the decisions approve, reject, or request changes, together with the Human_Approver identifier and an optional comment.
4. WHEN the Human_Approver selects request changes, THE Orchestrator SHALL pass the comment to the Fix_Drafter or Specialist_Agents for revision and return the revised output to the Approval_Gate.
5. WHEN the Human_Approver selects reject, THE Orchestrator SHALL close the Incident_Run without any external write action and record the decision in the Audit_Trail.
6. THE Kit SHALL provide no configuration option that bypasses the Approval_Gate.

### Requirement 11: Audit Trail

**User Story:** As a compliance officer, I want a complete audit trail for each incident run, so that every AI action and human decision is transparent and reviewable.

#### Acceptance Criteria

1. THE Kit SHALL record in the Audit_Trail, for each Incident_Run, every agent invocation, tool call, Adapter call, masked Foundation_Model input, Foundation_Model output, Foundation_Model identifier, approval decision, and external write action, each with a UTC timestamp.
2. THE Audit_Trail SHALL be append-only, with each entry containing a hash of the previous entry so that modification of any entry is detectable.
3. WHEN an Audit_Trail is verified, THE Kit SHALL produce a hash-chain verification report.
4. THE Kit SHALL produce a hash-chain verification report only as the result of an Audit_Trail verification.
5. THE hash-chain verification report SHALL state whether the hash chain is intact and SHALL identify the first entry at which the chain is broken.
6. THE Audit_Trail SHALL contain only masked content and SHALL contain zero unmasked Sensitive_Data values.
7. THE Kit SHALL export the Audit_Trail for an Incident_Run as a JSON Lines file.

### Requirement 12: Evaluation Harness and Metrics

**User Story:** As a hackathon jury member, I want measured evidence of value on seeded incidents, so that I can assess the kit's impact objectively.

#### Acceptance Criteria

1. THE Evaluation_Harness SHALL execute the Kit against every Seeded_Incident in the Synthetic_Dataset in a single command.
2. THE Evaluation_Harness SHALL measure triage time as the elapsed time from Incident_Run creation to RCA_Report presentation at the Approval_Gate.
3. THE Evaluation_Harness SHALL measure the MTTR proxy as the elapsed time from Incident_Run creation to a verified Draft_Fix, excluding time spent waiting for the Human_Approver.
4. THE Evaluation_Harness SHALL compute root-cause accuracy as the fraction of Seeded_Incidents for which the RCA_Report failure category and top-ranked suspected commit match the ground truth.
5. THE Evaluation_Harness SHALL compute first-fix accuracy as the fraction of Seeded_Incidents for which the first Draft_Fix passes the Seeded_Incident's hidden ground-truth acceptance tests.
6. THE Evaluation_Harness SHALL compute masking effectiveness as recall and precision of Sensitive_Data detection against the labelled synthetic Sensitive_Data values in the Synthetic_Dataset.
7. THE Evaluation_Harness SHALL compare triage time and MTTR proxy against the Baseline_Measurement for each Seeded_Incident and report the percentage reduction.
8. THE Evaluation_Harness SHALL produce a results report in JSON and Markdown containing per-incident and aggregate values for all Evaluation_Metrics, the Foundation_Model identifier, and the Kit version.
9. WHERE the Evaluation_Harness runs in automated mode, THE Evaluation_Harness SHALL supply a scripted approve decision at the Approval_Gate and SHALL label the results as automated-approval runs.

### Requirement 13: Synthetic Sample Application and Dataset

**User Story:** As a demo presenter, I want a synthetic .NET/Azure-style application with seeded incidents, so that the kit can be demonstrated and evaluated without client data or live infrastructure.

#### Acceptance Criteria

1. THE Sample_App SHALL be a .NET solution with at least two services communicating through a message queue abstraction compatible with Azure Service Bus semantics, instrumented with OpenTelemetry.
2. THE Synthetic_Dataset SHALL contain at least 5 Seeded_Incidents covering at least 4 distinct failure categories defined in the RCA_Skill.
3. THE Synthetic_Dataset SHALL provide, for each Seeded_Incident, an Incident_Input, logs, OpenTelemetry traces, dead-lettered messages where applicable, a git history containing the culprit commit, a ground-truth root cause, a reference fix, and hidden acceptance tests.
4. THE Synthetic_Dataset SHALL include labelled synthetic Sensitive_Data values in logs and messages covering every Sensitive_Data category listed in the Glossary.
5. THE Synthetic_Dataset SHALL contain only fictional data and SHALL contain zero client data, proprietary code, live credentials, private infrastructure topologies, or real employee PII.
6. THE Kit SHALL provide a generation script that regenerates the Synthetic_Dataset deterministically from a fixed seed.
7. THE Sample_App SHALL build and run its test suite locally using only the .NET SDK, without Azure credentials or network access to Azure.

### Requirement 14: Pluggable Adapters and Offline Operation

**User Story:** As an adopting team, I want mock adapters for offline use and pluggable real adapters, so that I can evaluate the kit safely and then connect it to my own services.

#### Acceptance Criteria

1. THE Kit SHALL define one Adapter interface each for logs/traces, message broker dead-letter access, source control history, and pull request hosting.
2. THE Kit SHALL provide a Mock_Adapter for each Adapter interface that operates on the Synthetic_Dataset and the local file system.
3. WHILE configured with Mock_Adapters only, THE Kit SHALL complete an Incident_Run without network access other than to the configured Foundation_Model endpoint.
4. WHERE a Real_Adapter is configured, THE Kit SHALL connect to Azure Monitor/Application Insights, Azure Service Bus, Azure DevOps, or GitHub through the corresponding Real_Adapter.
5. THE Kit SHALL read Real_Adapter credentials only from environment variables or a managed identity and SHALL exclude credentials from the APM_Package, configuration files, the Audit_Trail, and Foundation_Model inputs.
6. THE Kit SHALL select Adapters through a configuration file without code changes.
7. IF an Adapter cannot connect to its data source, THEN THE Kit SHALL report the Adapter name and error reason to the Orchestrator.
8. IF an Adapter cannot connect to its data source, THEN THE Orchestrator SHALL handle the failure as defined in Requirement 2, criterion 7.
9. IF an Adapter connection failure is reported without an Adapter name, THEN THE Orchestrator SHALL use the placeholder value "unknown adapter" and continue the failure handling defined in Requirement 2, criterion 7, without halting the Incident_Run.
10. IF an Adapter connection failure is reported without an error reason, THEN THE Orchestrator SHALL use the placeholder value "unknown reason" and continue the failure handling defined in Requirement 2, criterion 7, without halting the Incident_Run.

### Requirement 15: Foundation Model Support

**User Story:** As an adopting team, I want to know which foundation models are supported and to switch between them, so that I can use the model approved in my environment.

#### Acceptance Criteria

1. THE Kit SHALL support configuration of the Foundation_Model provider, model identifier, and endpoint through a configuration file.
2. THE README SHALL list each Foundation_Model on which the Evaluation_Harness has been executed, together with the resulting Evaluation_Metrics.
3. THE Kit SHALL record the Foundation_Model identifier and parameters (temperature and maximum tokens) used for each invocation in the Audit_Trail.

### Requirement 16: README and Demonstration Evidence

**User Story:** As a potential adopter or jury member, I want a complete README with demonstration evidence, so that I can understand, install, and evaluate the kit quickly.

#### Acceptance Criteria

1. THE README SHALL contain the sections: problem statement and target use case, intended users, how to use (setup, installation, execution), inputs, outputs, parameters, supported Foundation_Models, expected benefits, prerequisites and dependencies, example usage, and demonstration evidence.
2. THE README SHALL state the ER&D Software Engineering capability mapping and the Transversal industry applicability with the optional Life Sciences regulated-domain angle.
3. THE README SHALL include at least one sample RCA_Report, one sample Draft_PR description, one sample Audit_Trail excerpt, and the latest Evaluation_Harness results report.
4. THE README SHALL include screenshots or a demo link showing an end-to-end Incident_Run through the Approval_Gate.
5. THE README SHALL document the Responsible AI measures: Sensitive_Data masking, mandatory Approval_Gate, Audit_Trail transparency, evidence-cited conclusions, and known limitations.
6. WHILE no External_Factor failure occurs, WHEN a user follows the README installation and execution steps on a machine with the documented prerequisites, THE Kit SHALL complete a demo Incident_Run against a Seeded_Incident using Mock_Adapters.
7. IF a demo Incident_Run fails, THEN THE Kit SHALL report the failure cause in the run output and the Audit_Trail.
8. IF a demo Incident_Run fails because of an External_Factor, THEN THE Kit SHALL classify the failure as an environmental failure that is excluded from Kit defects.
9. IF a demo Incident_Run fails because of a cause other than an External_Factor, THEN THE Kit SHALL classify the failure as a Kit defect.
10. THE README SHALL document retry and troubleshooting steps for demo Incident_Run failures caused by External_Factors.

### Requirement 17: Responsible AI and Safety Controls

**User Story:** As a Responsible AI reviewer, I want explicit safety controls in the kit, so that its use is transparent, secure, and fair.

#### Acceptance Criteria

1. THE Orchestrator SHALL label every RCA_Report and Draft_PR as AI-generated and include the Foundation_Model identifier and Incident_Run identifier.
2. THE Orchestrator SHALL treat content retrieved from logs, traces, messages, and commits as untrusted data and SHALL ignore instructions embedded in that content.
3. THE Change_Correlator SHALL rank candidate commits using code-change evidence only and SHALL exclude author identity, author seniority, and commit frequency per author from the ranking criteria.
4. THE Kit SHALL restrict each Specialist_Agent to the tools and Adapters declared in the Specialist_Agent's Agent Definition.
5. IF an agent attempts a tool call outside the tools declared in the agent's Agent Definition, THEN THE Kit SHALL block the tool call and record the attempt in the Audit_Trail.
