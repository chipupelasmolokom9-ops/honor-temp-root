/*
 * WysseTemp insmod canary.
 *
 * Loads only if the module was built against the exact kernel release and the
 * symbol CRCs match (CONFIG_MODVERSIONS=y).  Seeing "hello, init_module works"
 * in dmesg means the capability/finit_module path is fully open and the same
 * setup can load KernelSU / SukiSU later.
 */
#include <linux/init.h>
#include <linux/module.h>

static int __init hello_init(void)
{
	pr_info("wyssetemp: hello, init_module works\n");
	return 0;
}

static void __exit hello_exit(void)
{
	pr_info("wyssetemp: bye\n");
}

module_init(hello_init);
module_exit(hello_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("WysseTemp insmod canary");
