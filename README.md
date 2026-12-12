# Ansible for F5 Distributed Cloud

Use these standalone Ansible playbooks to manage an origin pool and public load
balancer in a sandbox. Choose a starting point for your project.

| Goal | Start here |
| --- | --- |
| Run the HTTP starter or select an HTTPS profile | [Controller, inputs, and preview](https://f5-sales-demo.github.io/ansible/en/quickstart/) |
| Write a playbook that safely updates an existing object | [Lifecycle decisions and tracked role source](https://f5-sales-demo.github.io/ansible/en/lifecycle/#how-updates-work) |
| Choose fields and verification for a new profile | [Example configurations](https://f5-sales-demo.github.io/ansible/en/#examples) and [API contracts](https://f5-sales-demo.github.io/ansible/en/reference/api-families/) |
| Package a reusable module | [Collection design and mock acceptance](https://f5-sales-demo.github.io/ansible/en/best-practices/design-a-collection/) |

Copy the [starter project](examples/xc-http/) into a private directory. The
[eight HTTPS profiles](examples/profiles/) use the same entry points. OpenAPI
validation also uses the [widget schema](examples/fixtures/widget-api/openapi.json).
The [xcsh integration](https://github.com/f5-sales-demo/marketplace/tree/main/plugins/ansible)
is optional.

For a coding assistant, use the [abridged authoring guide](https://f5-sales-demo.github.io/ansible/llms-small.txt)
for project decisions, the [index](https://f5-sales-demo.github.io/ansible/llms.txt)
to find a specific guide, or the [full export](https://f5-sales-demo.github.io/ansible/llms-full.txt)
for the implementations.

## Contribute

Follow the [contribution process](CONTRIBUTING.md).

## License

See the [MIT license](LICENSE).
