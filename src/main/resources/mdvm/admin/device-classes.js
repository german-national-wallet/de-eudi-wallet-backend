"use strict";

const REVOKE_DEVICE_CLASSES_URL = "revokeDeviceClasses";
const JOBS_URL = `${REVOKE_DEVICE_CLASSES_URL}/jobs`;
const POLL_INTERVAL_MS = 5000;

const message = document.getElementById("message");
const dryRunButton = document.getElementById("dry-run");
const revokeButton = document.getElementById("revoke");

let latestJob = null;

function render(job) {
    latestJob = job;
    const kind = job.dry_run ? "Dry run" : "Revocation";
    const ended = job.finished_at ? `, ended ${job.finished_at}` : "";
    const error = job.error ? `: ${job.error}` : "";
    const stale = job.stale ? " without a heartbeat, its pod likely died; a new job replaces it" : "";
    document.getElementById("job").textContent =
        `${kind} ${job.status}${stale} – started by ${job.started_by} at ${job.started_at}${ended}${error}`;

    const result = job.statistics;
    const published = job.dry_run
        ? ""
        : ` ${result.revocations_published} revocation(s) published, ${result.revocations_failed} failed.`;
    document.getElementById("summary").textContent =
        `${result.accounts_checked} accounts checked, ${result.accounts_skipped} skipped; ` +
        `${result.accounts_affected_fixable} on fixable and ${result.accounts_affected_unfixable} on unfixable classes.` +
        published;
    const rows = result.affected_device_classes.map((deviceClass) => {
        const tr = document.createElement("tr");
        tr.append(
            cell(deviceClass.device_type),
            cell(deviceClass.vulnerability_id),
            cell(deviceClass.classification),
            cell(deviceClass.accounts_affected),
        );
        return tr;
    });
    document.getElementById("device-classes").replaceChildren(...rows);

    const running = isLive(job);
    dryRunButton.disabled = running;
    revokeButton.disabled =
        running || !job.dry_run || job.status !== "SUCCEEDED" || result.accounts_affected_unfixable === 0;
}

function isLive(job) {
    return job.status === "RUNNING" && !job.stale;
}

async function fetchJson(url) {
    const response = await request(url, {headers: {Accept: "application/json"}});
    return response.json();
}

async function poll(job) {
    render(job);
    while (isLive(latestJob)) {
        await new Promise((resolve) => setTimeout(resolve, POLL_INTERVAL_MS));
        render(await fetchJson(`${JOBS_URL}/${latestJob.job_id}`));
    }
}

async function refresh() {
    let job;
    try {
        job = await fetchJson(`${JOBS_URL}/latest`);
    } catch (e) {
        if (e.code !== "REVOCATION_JOB_NOT_FOUND") throw e;
        dryRunButton.disabled = false;
        showMessage(message, "No job yet, start a dry run", false);
        return;
    }
    showMessage(message, "", false);
    await poll(job);
}

async function start(dryRun) {
    dryRunButton.disabled = true;
    revokeButton.disabled = true;
    try {
        const response = await request(`${REVOKE_DEVICE_CLASSES_URL}?dryRun=${dryRun}`, {
            method: "POST",
            headers: {Accept: "application/json"},
        });
        showMessage(message, "", false);
        await poll(await response.json());
        if (latestJob.status === "FAILED") {
            showMessage(message, `${dryRun ? "Dry run" : "Revocation"} failed: ${latestJob.error}`, true);
        } else if (!dryRun && latestJob.status === "SUCCEEDED") {
            showMessage(message, `Published ${latestJob.statistics.revocations_published} revocation(s)`, false);
        }
    } catch (e) {
        if (e.code === "REVOCATION_JOB_IN_PROGRESS") {
            showMessage(message, "Another job is in progress, showing it", false);
            await refresh().catch((refreshError) => showMessage(message, refreshError.message, true));
        } else {
            showMessage(message, e.message, true);
            if (latestJob) render(latestJob);
            else dryRunButton.disabled = false;
        }
    }
}

function revoke() {
    const count = latestJob.statistics.accounts_affected_unfixable;
    if (!confirm(`Revoke ${count} account(s) on unfixable device classes?`)) return;
    return start(false);
}

dryRunButton.addEventListener("click", () => start(true));
revokeButton.addEventListener("click", revoke);
refresh().catch((e) => showMessage(message, e.message, true));
