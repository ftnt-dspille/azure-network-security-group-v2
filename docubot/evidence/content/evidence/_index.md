---
title: "Azure Network Security Group v2: evidence"
weight: 1
---

The NSG connector ran a full write round trip: the provision-and-retire playbook
created a test security group, read it back and deleted it. Each leg is marked
finished in the run's step records.

The connector's Configurations tab with the azure-nsg-lab configuration selected.

<!-- step: ev01-01-configuration -->
![nsg-01-configuration](nsg-01-configuration.png?height=600px)

The NSG Provision and Retire run, FINISHED, from the executed logs.

<!-- step: ev01-04-usecase-run -->
![nsg-04-usecase-run](nsg-04-usecase-run.png?height=600px)

The OUTPUT pane of the Create Test NSG step, the live provisioning response for
the new test security group.

<!-- step: ev01-05-step-output -->
![nsg-05-step-output](nsg-05-step-output.png?height=600px)
