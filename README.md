# headlamp-rbactory

[![CI](https://github.com/djryanj/headlamp-rbactory/actions/workflows/ci.yml/badge.svg)](https://github.com/djryanj/headlamp-rbactory/actions/workflows/ci.yml)
[![Rule checks](https://github.com/djryanj/headlamp-rbactory/actions/workflows/rules.yml/badge.svg)](https://github.com/djryanj/headlamp-rbactory/actions/workflows/rules.yml)

A [Headlamp](https://github.com/kubernetes-sigs/headlamp) plugin for reviewing Kubernetes RBAC: what each role and subject can do, why that is risky, and who can access a given resource.

**Status: an early spike.** The views work, but it is not published to Artifact Hub or the Headlamp plugin catalog, and its interfaces may change.

## What it does

- **Risk ratings** on Headlamp's Roles and Role Bindings tables, with a **Security findings** section in their details. Each finding names its rule, says why it matters and shows the PolicyRules that triggered it.
- **Principals**: the users, groups and ServiceAccounts that bindings name, with their roles and rating.
- **Access Audit**: for a resource (optionally a verb, namespace and object name), who can access it and through which binding and role.
- **Reports** in Markdown or CSV: that answer, or every high and critical permission and who holds it.

It is read-only. Everything is computed in the browser from the Roles and bindings your account is allowed to list, and it says so when something could not be read.

## Screenshots

Taken on a test cluster with the [demo roles](hack/demo-rbac.yaml).

**Risk ratings on the Roles table**

![Headlamp's Roles table with added Risk and Origin columns, rating each role from Low to Critical](docs/images/roles.png)

**Why a role is rated that way**

![A role's details with a Security findings section: rule R04, Read Secrets, rated Critical, with the permissions that triggered it](docs/images/role-findings.png)

**Principals**

![The Principals page, listing groups and service accounts with their bindings, roles and risk](docs/images/principals.png)

**Access Audit**

![The Access Audit page showing who can access Secrets in the demo namespace, with report download buttons](docs/images/access-audit.png)

## How far to trust it

The ratings follow a written specification, [docs/security-analysis-rules.md](docs/security-analysis-rules.md), with sources. `npm run check:rules` creates a throwaway [kind](https://kind.sigs.k8s.io/) cluster, checks the specification's claims about Kubernetes with real requests, and compares what the plugin reports with what the API server permits for random roles and bindings.

A clean run is not proof. Severity levels are judgement calls and are not compared. The analysis reads RBAC only: not other authorizers, admission control or who is in a group. No finding does not mean safe.

## Try it

Headlamp loads a plugin from a directory holding its built `main.js` and `package.json`.

```bash
npm ci
npm run build
```

To run it against a throwaway cluster with some deliberately risky demo roles:

```bash
kind create cluster --name rbactory
kubectl --context kind-rbactory apply -f hack/demo-rbac.yaml

mkdir -p /tmp/hl/headlamp-rbactory
cp -r dist/. package.json /tmp/hl/headlamp-rbactory/
kind get kubeconfig --name rbactory --internal > /tmp/hl/kubeconfig
chmod -R a+rX /tmp/hl   # makes these credentials readable: test clusters only

docker run -d --name rbactory-headlamp --network kind -p 4466:4466 \
  -v /tmp/hl/kubeconfig:/kubeconfig:ro \
  -v /tmp/hl/headlamp-rbactory:/headlamp/plugins/headlamp-rbactory:ro \
  ghcr.io/headlamp-k8s/headlamp:latest -kubeconfig /kubeconfig
```

Then open <http://localhost:4466/c/kind-rbactory/roles>. The demo roles bind full control to every signed-in user, so never apply them to a cluster you care about.

For the desktop app or an in-cluster install, see Headlamp's [plugin documentation](https://headlamp.dev/docs/latest/development/plugins/).

## Develop

The repository has a devcontainer with Node, kubectl, kind and Docker. Open the folder in VS Code and choose "Dev Containers: Reopen in Container".

```bash
npm start              # watch and rebuild
npm test               # unit and component tests
npm run tsc            # type check
npm run lint
npm run format
npm run i18n           # extract translatable strings
npm run storybook
npm run check:rules    # about ten minutes; needs Docker, kind, kubectl and openssl
```

Layout:

| Path | What is there |
|---|---|
| `src/rbac/` | The analysis: plain TypeScript, no React or Headlamp imports |
| `src/components/` | The views |
| `docs/security-analysis-rules.md` | The specification. A change in behaviour starts here |
| `docs/images/` | The screenshots above |
| `docs/parity/` | What has been carried over from k8s-rbactory, and a work log |
| `hack/` | Demo fixtures and the checks against a real API server |

## Relationship to k8s-rbactory

This carries features of the standalone k8s-rbactory tool ([frontend](https://github.com/djryanj/k8s-rbactory-frontend), [backend](https://github.com/djryanj/k8s-rbactory-backend)) into Headlamp. The backend is not needed here. The security analysis was rewritten from the specification rather than ported, because the original did not follow how Kubernetes RBAC works. [docs/parity/FEATURES.md](docs/parity/FEATURES.md) lists what is done and what is not, including policy authoring, which has not been started.

## License

[Apache-2.0](LICENSE).
