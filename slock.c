/* See LICENSE file for license details. */
#ifdef __linux__
#define _GNU_SOURCE
#else
#define _XOPEN_SOURCE 500
#endif

#include <ctype.h>
#include <errno.h>
#include <grp.h>
#include <pwd.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <security/pam_appl.h>
#include <X11/extensions/Xrandr.h>
#include <X11/keysym.h>
#include <X11/Xlib.h>
#include <X11/Xutil.h>

#include "util.h"

char *argv0;

enum {
	INIT,
	INPUT,
	FAILED,
	PAM,
	NUMCOLS
};

struct lock {
	int screen;
	Window root, win;
	Pixmap pmap;
	unsigned long colors[NUMCOLS];
};

struct xrandr {
	int active;
	int evbase;
	int errbase;
};

#include "config.h"

static void
die(const char *errstr, ...)
{
	va_list ap;

	va_start(ap, errstr);
	vfprintf(stderr, errstr, ap);
	va_end(ap);
	exit(1);
}

#ifdef __linux__
#include <fcntl.h>
#include <linux/oom.h>

static void
dontkillme(void)
{
	FILE *f;
	const char oomfile[] = "/proc/self/oom_score_adj";

	if (!(f = fopen(oomfile, "w"))) {
		if (errno == ENOENT)
			return;
		die("slock: fopen %s: %s\n", oomfile, strerror(errno));
	}
	fprintf(f, "%d", OOM_SCORE_ADJ_MIN);
	if (fclose(f)) {
		if (errno == EACCES)
			die("slock: unable to disable OOM killer. "
			    "Make sure to suid or sgid slock.\n");
		else
			die("slock: fclose %s: %s\n", oomfile, strerror(errno));
	}
}
#endif

static int
pam_conv_fn(int num_msg, const struct pam_message **msg,
            struct pam_response **resp, void *appdata_ptr)
{
	const char *pw = appdata_ptr;
	struct pam_response *r;
	size_t pwlen;
	int i, j, err = PAM_CONV_ERR;

	if (num_msg <= 0 || num_msg > PAM_MAX_NUM_MSG || !msg || !resp)
		return PAM_CONV_ERR;

	if (!(r = calloc((size_t)num_msg, sizeof(*r))))
		return PAM_BUF_ERR;

	for (i = 0; i < num_msg; i++) {
		if (!msg[i]) {
			err = PAM_CONV_ERR;
			goto fail;
		}
		switch (msg[i]->msg_style) {
		case PAM_PROMPT_ECHO_OFF:
			if (!pw) {
				err = PAM_CONV_ERR;
				goto fail;
			}
			pwlen = strlen(pw) + 1;
			if (!(r[i].resp = malloc(pwlen))) {
				err = PAM_BUF_ERR;
				goto fail;
			}
			memcpy(r[i].resp, pw, pwlen);
			r[i].resp_retcode = 0;
			break;
		case PAM_TEXT_INFO:
		case PAM_ERROR_MSG:
			r[i].resp = NULL;
			r[i].resp_retcode = 0;
			break;
		default:
			err = PAM_CONV_ERR;
			goto fail;
		}
	}

	*resp = r;
	return PAM_SUCCESS;

fail:
	for (j = 0; j < i; j++) {
		if (r[j].resp) {
			explicit_bzero(r[j].resp, strlen(r[j].resp));
			free(r[j].resp);
		}
	}
	free(r);
	*resp = NULL;
	return err;
}

static void
notify_systemd_ready(void)
{
	const char *sockpath;
	struct sockaddr_un addr;
	size_t len;
	socklen_t addrlen;
	int fd;

	sockpath = getenv("NOTIFY_SOCKET");
	if (!sockpath)
		return;
	if (sockpath[0] != '/' && sockpath[0] != '@')
		goto out;
	len = strlen(sockpath);
	if (len < 2 || len >= sizeof(addr.sun_path))
		goto out;

	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	memcpy(addr.sun_path, sockpath, len);
	if (addr.sun_path[0] == '@') {
		addr.sun_path[0] = '\0';
		addrlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + len);
	} else {
		addrlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + len + 1);
	}

	fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd >= 0) {
		(void)sendto(fd, "READY=1", 7, MSG_NOSIGNAL,
		             (struct sockaddr *)&addr, addrlen);
		close(fd);
	}
out:
	unsetenv("NOTIFY_SOCKET");
}

static char *
getusername(uid_t uid)
{
	struct passwd *pw;
	char *name;
	size_t len;

	/* Look up the real caller's username from UID, never $USER */
	errno = 0;
	if (!(pw = getpwuid(uid))) {
		if (errno)
			die("slock: getpwuid: %s\n", strerror(errno));
		else
			die("slock: cannot retrieve password entry\n");
	}
	len = strlen(pw->pw_name) + 1;
	if (!(name = malloc(len)))
		die("slock: out of memory\n");
	memcpy(name, pw->pw_name, len);
	return name;
}

static void
readpw(Display *dpy, struct xrandr *rr, struct lock **locks, int nscreens,
       const char *username)
{
	XRRScreenChangeNotifyEvent *rre;
	char buf[32], passwd[256];
	int num, screen, running, failure, retval;
	unsigned int len, color, oldc;
	const char *service;
	struct pam_conv conv;
	pam_handle_t *pamh;
	KeySym ksym;
	XEvent ev;

	len = 0;
	running = 1;
	failure = 0;
	oldc = INIT;

	while (running && !XNextEvent(dpy, &ev)) {
		if (ev.type == KeyPress) {
			explicit_bzero(&buf, sizeof(buf));
			num = XLookupString(&ev.xkey, buf, sizeof(buf), &ksym, 0);
			if (IsKeypadKey(ksym)) {
				if (ksym == XK_KP_Enter)
					ksym = XK_Return;
				else if (ksym >= XK_KP_0 && ksym <= XK_KP_9)
					ksym = (ksym - XK_KP_0) + XK_0;
			}
			if (IsFunctionKey(ksym) ||
			    IsKeypadKey(ksym) ||
			    IsMiscFunctionKey(ksym) ||
			    IsPFKey(ksym) ||
			    IsPrivateKeypadKey(ksym))
				continue;
			switch (ksym) {
			case XK_Return:
				passwd[len] = '\0';
				service = len ? pam_service : pam_fprint_service;
				conv.conv = pam_conv_fn;
				conv.appdata_ptr = len ? passwd : NULL;

				color = PAM;
				for (screen = 0; screen < nscreens; screen++) {
					XSetWindowBackground(dpy,
					                     locks[screen]->win,
					                     locks[screen]->colors[color]);
					XClearWindow(dpy, locks[screen]->win);
					XRaiseWindow(dpy, locks[screen]->win);
				}
				XSync(dpy, False);
				oldc = color;

				pamh = NULL;
				retval = pam_start(service, username, &conv, &pamh);
				if (retval == PAM_SUCCESS)
					(void)pam_set_item(pamh, PAM_XDISPLAY,
					                   DisplayString(dpy));
				if (retval == PAM_SUCCESS)
					retval = pam_authenticate(pamh, 0);
				explicit_bzero(passwd, sizeof(passwd));
				len = 0;
				conv.appdata_ptr = NULL;
				if (retval == PAM_SUCCESS)
					retval = pam_acct_mgmt(pamh, 0);

				if (retval == PAM_SUCCESS) {
					running = 0;
				} else {
					fprintf(stderr, "slock: %s\n",
					        pamh ? pam_strerror(pamh, retval)
					             : "pam_start failed");
					running = 1;
				}
				if (pamh)
					pam_end(pamh, retval);

				if (running) {
					XBell(dpy, 100);
					failure = 1;
					XSync(dpy, False);
					while (XCheckTypedEvent(dpy, KeyPress, &ev) ||
					       XCheckTypedEvent(dpy, KeyRelease, &ev))
						;
				}
				break;
			case XK_Escape:
				explicit_bzero(&passwd, sizeof(passwd));
				len = 0;
				break;
			case XK_BackSpace:
				if (len)
					explicit_bzero(&passwd[--len], 1);
				break;
			default:
				if (num && !iscntrl((unsigned char)buf[0]) &&
				    (len + num < sizeof(passwd))) {
					memcpy(passwd + len, buf, num);
					len += num;
				} else if (buf[0] == '\025') { /* ctrl-u clears input */
					explicit_bzero(&passwd, sizeof(passwd));
					len = 0;
				}
				break;
			}
			color = len ? INPUT : ((failure || failonclear) ? FAILED : INIT);
			if (running && oldc != color) {
				for (screen = 0; screen < nscreens; screen++) {
					XSetWindowBackground(dpy,
					                     locks[screen]->win,
					                     locks[screen]->colors[color]);
					XClearWindow(dpy, locks[screen]->win);
				}
				oldc = color;
			}
		} else if (rr->active && ev.type == rr->evbase + RRScreenChangeNotify) {
			rre = (XRRScreenChangeNotifyEvent*)&ev;
			for (screen = 0; screen < nscreens; screen++) {
				if (locks[screen]->win == rre->window) {
					if (rre->rotation == RR_Rotate_90 ||
					    rre->rotation == RR_Rotate_270)
						XResizeWindow(dpy, locks[screen]->win,
						              rre->height, rre->width);
					else
						XResizeWindow(dpy, locks[screen]->win,
						              rre->width, rre->height);
					XClearWindow(dpy, locks[screen]->win);
					break;
				}
			}
		} else {
			for (screen = 0; screen < nscreens; screen++)
				XRaiseWindow(dpy, locks[screen]->win);
		}
	}
}

static struct lock *
lockscreen(Display *dpy, struct xrandr *rr, int screen)
{
	char curs[] = {0, 0, 0, 0, 0, 0, 0, 0};
	int i, ptgrab, kbgrab;
	struct lock *lock;
	XColor color, dummy;
	XSetWindowAttributes wa;
	Cursor invisible;

	if (dpy == NULL || screen < 0 || !(lock = malloc(sizeof(struct lock))))
		return NULL;

	lock->screen = screen;
	lock->root = RootWindow(dpy, lock->screen);

	for (i = 0; i < NUMCOLS; i++) {
		XAllocNamedColor(dpy, DefaultColormap(dpy, lock->screen),
		                 colorname[i], &color, &dummy);
		lock->colors[i] = color.pixel;
	}

	/* init */
	wa.override_redirect = 1;
	wa.background_pixel = lock->colors[INIT];
	lock->win = XCreateWindow(dpy, lock->root, 0, 0,
	                          DisplayWidth(dpy, lock->screen),
	                          DisplayHeight(dpy, lock->screen),
	                          0, DefaultDepth(dpy, lock->screen),
	                          CopyFromParent,
	                          DefaultVisual(dpy, lock->screen),
	                          CWOverrideRedirect | CWBackPixel, &wa);
	lock->pmap = XCreateBitmapFromData(dpy, lock->win, curs, 8, 8);
	invisible = XCreatePixmapCursor(dpy, lock->pmap, lock->pmap,
	                                &color, &color, 0, 0);
	XDefineCursor(dpy, lock->win, invisible);

	/* Try to grab mouse pointer *and* keyboard for 600ms, else fail the lock */
	for (i = 0, ptgrab = kbgrab = -1; i < 6; i++) {
		if (ptgrab != GrabSuccess) {
			ptgrab = XGrabPointer(dpy, lock->root, False,
			                      ButtonPressMask | ButtonReleaseMask |
			                      PointerMotionMask, GrabModeAsync,
			                      GrabModeAsync, None, invisible, CurrentTime);
		}
		if (kbgrab != GrabSuccess) {
			kbgrab = XGrabKeyboard(dpy, lock->root, True,
			                       GrabModeAsync, GrabModeAsync, CurrentTime);
		}

		/* input is grabbed: we can lock the screen */
		if (ptgrab == GrabSuccess && kbgrab == GrabSuccess) {
			XMapRaised(dpy, lock->win);
			if (rr->active)
				XRRSelectInput(dpy, lock->win, RRScreenChangeNotifyMask);

			XSelectInput(dpy, lock->root, SubstructureNotifyMask);
			return lock;
		}

		/* retry on AlreadyGrabbed but fail on other errors */
		if ((ptgrab != AlreadyGrabbed && ptgrab != GrabSuccess) ||
		    (kbgrab != AlreadyGrabbed && kbgrab != GrabSuccess))
			break;

		usleep(100000);
	}

	/* we couldn't grab all input: fail out */
	if (ptgrab != GrabSuccess)
		fprintf(stderr, "slock: unable to grab mouse pointer for screen %d\n",
		        screen);
	if (kbgrab != GrabSuccess)
		fprintf(stderr, "slock: unable to grab keyboard for screen %d\n",
		        screen);
	return NULL;
}

static void
usage(void)
{
	die("usage: slock [-v]\n");
}

int
main(int argc, char **argv) {
	struct xrandr rr;
	struct lock **locks;
	uid_t ruid;
	gid_t rgid;
	char *username;
	Display *dpy;
	int s, nlocks, nscreens;

	if (argc > 1 && !strcmp(argv[1], "-v")) {
		puts("slock-"VERSION);
		return 0;
	} else if (argc > 1) {
		usage();
	}

	ruid = getuid();
	rgid = getgid();

#ifdef __linux__
	dontkillme();
#endif

	/* drop privileges permanently to the real caller before NSS or X11 */
	if (geteuid() == 0) {
		if (setgroups(0, NULL) < 0)
			die("slock: setgroups: %s\n", strerror(errno));
	}
#ifdef __linux__
	{
		uid_t cr, ce, cs;
		gid_t gr, ge, gs;

		if (setresgid(rgid, rgid, rgid) < 0)
			die("slock: setresgid: %s\n", strerror(errno));
		if (setresuid(ruid, ruid, ruid) < 0)
			die("slock: setresuid: %s\n", strerror(errno));
		if (getresgid(&gr, &ge, &gs) < 0 ||
		    gr != rgid || ge != rgid || gs != rgid ||
		    getresuid(&cr, &ce, &cs) < 0 ||
		    cr != ruid || ce != ruid || cs != ruid)
			die("slock: failed to drop privileges\n");
	}
#else
	if (setgid(rgid) < 0)
		die("slock: setgid: %s\n", strerror(errno));
	if (setuid(ruid) < 0)
		die("slock: setuid: %s\n", strerror(errno));
	if (geteuid() != ruid || getegid() != rgid)
		die("slock: failed to drop privileges\n");
#endif

	username = getusername(ruid);

	if (!(dpy = XOpenDisplay(NULL)))
		die("slock: cannot open display\n");

	/* check for Xrandr support */
	rr.active = XRRQueryExtension(dpy, &rr.evbase, &rr.errbase);

	/* get number of screens in display "dpy" and blank them */
	nscreens = ScreenCount(dpy);
	if (!(locks = calloc(nscreens, sizeof(struct lock *))))
		die("slock: out of memory\n");
	for (nlocks = 0, s = 0; s < nscreens; s++) {
		if ((locks[s] = lockscreen(dpy, &rr, s)) != NULL)
			nlocks++;
		else
			break;
	}
	XSync(dpy, 0);

	/* did we manage to lock everything? */
	if (nlocks != nscreens) {
		free(username);
		return 1;
	}

	/* notify systemd (if running under Type=notify) after lock windows are mapped */
	notify_systemd_ready();

	/* everything is now blank. Wait for the correct password or fingerprint */
	readpw(dpy, &rr, locks, nscreens, username);
	free(username);

	return 0;
}
