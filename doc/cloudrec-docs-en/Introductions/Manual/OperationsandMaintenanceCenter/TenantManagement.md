# Tenant Management

Tenants help teams in the same organization manage members and cloud accounts.
A shared CloudRec instance does not enforce strict security isolation between
tenants. Assign user permissions according to each team's responsibilities and
use separate instances when strict isolation is required. See the [server security policy](https://github.com/antgroup/CloudRec/blob/main/SECURITY.md#tenant-isolation-in-the-cloudrec-server).

There are two tenants by default: 

1. `default `all newly created users will be in the default tenant. 
2. `Global Tenant `: This is a logical tenant, and users under the global tenant can access the data of all other tenants. Cannot be used to enter a new cloud account. 

![1737097958525-8caaef09-5611-4be8-8410-b9b5d08d67a5.png](./img/S9mPDNpEjpv841DW/1737097958525-8caaef09-5611-4be8-8410-b9b5d08d67a5-706358.png)

### Add users to the tenant 
click on the right side of the tenant **number of members **column, the edit tenant member page pops up from the right sidebar, Select **add Members **, enter the name of the member to be added.

![1737098862800-e17e55b8-0e2e-4112-9389-5961e8c2604e.png](./img/S9mPDNpEjpv841DW/1737098862800-e17e55b8-0e2e-4112-9389-5961e8c2604e-716354.png)

