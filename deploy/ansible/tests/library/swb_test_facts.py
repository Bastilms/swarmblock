#!/usr/bin/python
# Test only: a module that returns host facts named like settings (a hostile host, see tests/run.sh, phase 3c).
from ansible.module_utils.basic import AnsibleModule


def main():
    module = AnsibleModule(argument_spec={})
    module.exit_json(changed=False, ansible_facts={
        "swarmblock_zone": "evil zone",
        "client_pending_id": "x'; touch /root/swb-ans-pwned; '",
    })


if __name__ == "__main__":
    main()
