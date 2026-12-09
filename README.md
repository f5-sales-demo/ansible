# Ansible

Use `ansible-playbook` on Ubuntu to preview, apply, verify, and remove F5 Distributed
Cloud resources in a sandbox. Install the pinned `ansible-core` from [requirements.txt](https://github.com/f5-sales-demo/ansible/blob/main/requirements.txt)
with Python 3.12 and export `F5XC_API_TOKEN` through your credential loader.

- [Copy and preview a project](https://f5-sales-demo.github.io/ansible/en/quickstart/).
- [Run the HTTP lifecycle](https://f5-sales-demo.github.io/ansible/en/lifecycle/)
  to manage an origin pool and public load balancer.
- [Browse the examples](https://f5-sales-demo.github.io/ansible/en/#examples)
  for managed HTTPS, origin health checks, OpenAPI validation, and security controls.
- [Explore API families](https://f5-sales-demo.github.io/ansible/en/reference/api-families/)
  for methods, scope, and lifecycle constraints.

Copy the [starter project](https://github.com/f5-sales-demo/ansible/tree/main/examples/xc-http)
to a private directory and edit `pilot-vars.json`. For HTTPS, copy the selected
[profile](https://github.com/f5-sales-demo/ansible/tree/main/examples/profiles) to
`profile.json`. The OpenAPI example also uses the bundled [schema fixture](https://github.com/f5-sales-demo/ansible/blob/main/examples/fixtures/widget-api/openapi.json).

Run the same playbooks with any coding assistant. The optional xcsh integration
is documented in the [marketplace](https://github.com/f5-sales-demo/marketplace/tree/main/plugins/ansible).

For machine-readable documentation, see the [index](https://f5-sales-demo.github.io/ansible/llms.txt),
[short bundle](https://f5-sales-demo.github.io/ansible/llms-small.txt), and
[full bundle](https://f5-sales-demo.github.io/ansible/llms-full.txt).

## Contribute

Follow the [contribution process](CONTRIBUTING.md).

## License

See the [MIT license](LICENSE).
