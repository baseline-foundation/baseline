# Contingency plan — <system name>

Approved <date> by <role> · Tested <date> · Reviewed and tested every <12> months

## Objectives

| | |
|---|---|
| Recovery time objective | <hours until the essential functions run again> |
| Recovery point objective | <how much data may be lost: for example, none for what is in version control; the last backup for the database> |
| Restoration priority | 1. <first>; 2. <second>; 3. <the rest> |

**Essential functions and the assets behind them:** <what must keep working, and which components and providers it runs on>.

## Who does what

<Who decides to invoke the plan, who carries out each step, who is told. Name roles, not people.>

## What happens in each case

| If | Then |
|---|---|
| <the primary hosting or site is lost> | <restore from where, or fail over to where, within the objective> |
| <the code host or a key provider is unavailable> | <what keeps running; what waits> |
| <DNS or the network fails> | <...> |
| <the people who run it cannot connect> | <...> |
| <a compromise> | <handle as an incident; restore from a known-good state; rotate credentials> |

**Emergency access:** <how authorized people reach the system's information in an emergency>.

**Alternate telecommunications:** <the alternate service, or the provider's provision you rely on. If you buy no carrier service yourself, say so, and say whether Telecommunications Service Priority applies>.

## Coordination with other plans

<Which incident response, recovery, supplier and facility plans this works with, and what happens in a wide-area disruption that affects your alternate site too.>

## Tests

| Date | What was tested | Result | Acted on |
|---|---|---|---|
| <date> | <the restore or failover rehearsed, and how its success was verified> | <passed / failed> | <what changed as a result> |
