# Demo on Google Cloud

The public demo at <https://demo.lohkaus.eu> is the released container image with a pre-filled SQLite database, running read-only on Cloud Run.

- **Image:** [`deploy/demo/Dockerfile`](https://github.com/lohkaus/lohkaus/blob/main/deploy/demo/Dockerfile) puts the demo data on top of `ghcr.io/lohkaus/lohkaus:latest`. [`deploy/demo/seed.py`](https://github.com/lohkaus/lohkaus/blob/main/deploy/demo/seed.py) fills it with:
    - about 5000 flows between 25 applications in deliberately messy subnets (PCI systems next to ordinary app servers, test databases next to production ones), plus 6 segmentation policies and a deny-first boundary (no RDP / SMB / WinRM / SSH between environments);
    - a subnet recommendation from the optimizer and a second one reviewed by an AI model, both with migration plans. The review was written by the model for this data and is kept in [`deploy/demo/claude_review.json`](https://github.com/lohkaus/lohkaus/blob/main/deploy/demo/claude_review.json), so the demo needs no API key. The seed replays it through the same validation as a live review;
    - three re-subnet plans: one copied from the best recommendation, a hand-made "quick wins" plan that only moves the PCI and test systems out of the flat network, and one from a region migration of the web tier to Azure;
    - seven analysed firewall rulesets (PAN-OS, FortiGate, Cisco ASA, NSX, Azure Firewall, iptables, NVIDIA Onyx);
    - four load balancer configurations (NetScaler, F5 BIG-IP, NSX Advanced LB, Azure App Gateway / Front Door / Load Balancer);
    - internet exposure data (InternetDB, a scan without host names, public DNS, NAT);
    - internet egress traffic with categories and an allowlist that leaves some destinations unapproved;
    - labels from host names and a ServiceNow CMDB export ([`tests/fixtures/labels/`](https://github.com/lohkaus/lohkaus/tree/main/tests/fixtures/labels)), and the detected core services (DNS, AD, syslog, monitoring, jump hosts);
    - a synthetic Tenable vulnerability scan ([`tests/fixtures/vulns/`](https://github.com/lohkaus/lohkaus/tree/main/tests/fixtures/vulns)) for risk scoring and blast radius.
- **Read-only:** `LOHKAUS_READ_ONLY=1` refuses every request that would change data (HTTP 403) and the UI treats every visitor as a viewer. AI is turned off.
- **Deploys:** [`.github/workflows/demo.yml`](https://github.com/lohkaus/lohkaus/blob/main/.github/workflows/demo.yml) builds the image and deploys a new Cloud Run revision after every successful release and on demand (*Actions → Demo → Run workflow*). Because the demo is read-only, its data never changes, so it needs no scheduled reset; every new revision starts from the same clean copy anyway.
- **No keys in GitHub:** the workflow signs in to Google Cloud with [Workload Identity Federation](https://cloud.google.com/iam/docs/workload-identity-federation-with-deployment-pipelines). Only tokens issued to workflows on the `main` branch of `lohkaus/lohkaus` are accepted.
- **Cost:** with `--min-instances 0` the service scales to zero when nobody uses it, so it normally stays within the Cloud Run free tier. Artifact Registry keeps only the five newest demo images.

## One-time setup

Run these commands in [Cloud Shell](https://shell.cloud.google.com/) or anywhere with `gcloud` installed, all in the same shell session, because later steps reuse the variables.

!!! note "Project ID"
    `PROJECT_ID` is the project **ID**, which can differ from its name: a project created in the console often gets a suffix, such as `lohkaus-demo-518310`. Cloud Shell shows the ID in its prompt, and `gcloud projects list` lists them. If the project already exists, set `PROJECT_ID` to its ID and skip `gcloud projects create` and the billing commands.

### 1. Project and APIs

```sh
PROJECT_ID=lohkaus-demo
REGION=europe-north1            # Finland; supports Cloud Run domain mappings
GITHUB_REPO=lohkaus/lohkaus

gcloud projects create "$PROJECT_ID" --name="Lohkaus demo"
gcloud billing accounts list
gcloud billing projects link "$PROJECT_ID" --billing-account=XXXXXX-XXXXXX-XXXXXX   # an ID from the list above
gcloud config set project "$PROJECT_ID"
PROJECT_NUMBER=$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)')

gcloud services enable run.googleapis.com artifactregistry.googleapis.com \
  iam.googleapis.com iamcredentials.googleapis.com sts.googleapis.com
```

### 2. Image repository with a cleanup policy

```sh
gcloud artifacts repositories create lohkaus --repository-format=docker \
  --location="$REGION" --description="Lohkaus demo images"

cat > cleanup.json <<'EOF'
[
  {"name": "keep-newest-5", "action": {"type": "Keep"}, "mostRecentVersions": {"keepCount": 5}},
  {"name": "delete-older", "action": {"type": "Delete"}, "condition": {"olderThan": "7d"}}
]
EOF
gcloud artifacts repositories set-cleanup-policies lohkaus --location="$REGION" \
  --policy=cleanup.json --no-dry-run
```

### 3. Service accounts

`lohkaus-demo-run` is the identity the demo runs as. It needs no roles. `lohkaus-deploy` is what the GitHub workflow uses: it may push images to the repository, deploy Cloud Run services and run them as `lohkaus-demo-run`.

```sh
gcloud iam service-accounts create lohkaus-demo-run --display-name="Lohkaus demo (runtime)"
gcloud iam service-accounts create lohkaus-deploy --display-name="Lohkaus demo deploy (GitHub Actions)"
RUN_SA="lohkaus-demo-run@${PROJECT_ID}.iam.gserviceaccount.com"
DEPLOY_SA="lohkaus-deploy@${PROJECT_ID}.iam.gserviceaccount.com"

gcloud projects add-iam-policy-binding "$PROJECT_ID" \
  --member="serviceAccount:${DEPLOY_SA}" --role=roles/run.admin --condition=None
gcloud artifacts repositories add-iam-policy-binding lohkaus --location="$REGION" \
  --member="serviceAccount:${DEPLOY_SA}" --role=roles/artifactregistry.writer
gcloud iam service-accounts add-iam-policy-binding "$RUN_SA" \
  --member="serviceAccount:${DEPLOY_SA}" --role=roles/iam.serviceAccountUser
```

### 4. Workload Identity Federation for GitHub Actions

```sh
gcloud iam workload-identity-pools create github --location=global \
  --display-name="GitHub Actions"

gcloud iam workload-identity-pools providers create-oidc lohkaus --location=global \
  --workload-identity-pool=github --display-name="lohkaus/lohkaus" \
  --issuer-uri="https://token.actions.githubusercontent.com" \
  --attribute-mapping="google.subject=assertion.sub,attribute.repository=assertion.repository,attribute.ref=assertion.ref" \
  --attribute-condition="assertion.repository=='${GITHUB_REPO}' && assertion.ref=='refs/heads/main'"

gcloud iam service-accounts add-iam-policy-binding "$DEPLOY_SA" \
  --role=roles/iam.workloadIdentityUser \
  --member="principalSet://iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/github/attribute.repository/${GITHUB_REPO}"
```

### 5. Repository variables

Set these under *Settings → Secrets and variables → Actions → Variables*. None of them is a secret. The commands print the values:

```sh
echo "GCP_PROJECT_ID=${PROJECT_ID}"
echo "GCP_REGION=${REGION}"
echo "GCP_DEPLOY_SA=${DEPLOY_SA}"
echo "GCP_WIF_PROVIDER=projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/github/providers/lohkaus"
```

Or, with the GitHub CLI:

```sh
gh variable set GCP_PROJECT_ID --repo "$GITHUB_REPO" --body "$PROJECT_ID"
gh variable set GCP_REGION --repo "$GITHUB_REPO" --body "$REGION"
gh variable set GCP_DEPLOY_SA --repo "$GITHUB_REPO" --body "$DEPLOY_SA"
gh variable set GCP_WIF_PROVIDER --repo "$GITHUB_REPO" \
  --body "projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/github/providers/lohkaus"
```

Then run *Actions → Demo → Run workflow* once. The run's summary shows the `*.run.app` URL of the new service.

### 6. Custom domain demo.lohkaus.eu

The service has to exist (step 5) before you can map a domain to it. First verify that you own the domain. This opens Google Search Console, where you add a TXT record to the DNS zone:

```sh
gcloud domains verify lohkaus.eu
gcloud domains list-user-verified
```

Then map the name and read the DNS record it needs:

```sh
gcloud beta run domain-mappings create --service lohkaus-demo --domain demo.lohkaus.eu --region "$REGION"
gcloud beta run domain-mappings describe --domain demo.lohkaus.eu --region "$REGION" \
  --format='value(status.resourceRecords)'
```

At your DNS provider, add `demo CNAME ghs.googlehosted.com.`. Google issues the TLS certificate by itself, usually within 15 to 60 minutes.

## Documentation site DNS (lohkaus.eu)

The documentation is published to the `gh-pages` branch by [`.github/workflows/docs.yml`](https://github.com/lohkaus/lohkaus/blob/main/.github/workflows/docs.yml), and the site includes a `CNAME` file for `lohkaus.eu`. In *Settings → Pages*, set the source to the `gh-pages` branch, set the custom domain to `lohkaus.eu`, and turn on *Enforce HTTPS* once the certificate is ready. The DNS records for the apex domain:

```
lohkaus.eu.      A     185.199.108.153
lohkaus.eu.      A     185.199.109.153
lohkaus.eu.      A     185.199.110.153
lohkaus.eu.      A     185.199.111.153
lohkaus.eu.      AAAA  2606:50c0:8000::153
lohkaus.eu.      AAAA  2606:50c0:8001::153
lohkaus.eu.      AAAA  2606:50c0:8002::153
lohkaus.eu.      AAAA  2606:50c0:8003::153
www.lohkaus.eu.  CNAME lohkaus.github.io.
demo.lohkaus.eu. CNAME ghs.googlehosted.com.
```

## Running the demo image locally

```sh
docker build -f deploy/demo/Dockerfile --build-arg BASE_IMAGE=ghcr.io/lohkaus/lohkaus:latest -t lohkaus-demo .
docker run --rm -p 8000:8000 lohkaus-demo     # http://localhost:8000
```
