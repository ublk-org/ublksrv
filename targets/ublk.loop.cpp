// SPDX-License-Identifier: MIT or GPL-2.0-only

#include <config.h>

#include <poll.h>
#include <sys/epoll.h>
#include <linux/falloc.h>

#include "ublksrv_tgt.h"

struct loop_tgt_data {
	bool user_copy;
	bool auto_zc;
	bool zero_copy;
	bool shmem_zc;
	bool block_device;
	unsigned long offset;
};

static bool backing_supports_discard(char *name)
{
	int fd;
	char buf[512];
	int len;

	len = snprintf(buf, 512, "/sys/block/%s/queue/discard_max_hw_bytes",
			basename(name));
	buf[len] = 0;
	fd = open(buf, O_RDONLY);
	if (fd > 0) {
		char val[128];
		int ret = pread(fd, val, 128, 0);
		unsigned long long bytes = 0;

		close(fd);
		if (ret > 0)
			bytes = strtol(val, NULL, 10);

		if (bytes > 0)
			return true;
	}
	return false;
}

static int loop_setup_tgt(struct ublksrv_dev *dev, int type)
{
	struct ublksrv_tgt_info *tgt = &dev->tgt;
	const struct ublksrv_ctrl_dev *cdev = ublksrv_get_ctrl_dev(dev);
	const struct ublksrv_ctrl_dev_info *info = ublksrv_ctrl_get_dev_info(cdev);
	int fd, ret;
	unsigned long direct_io = 0;
	struct ublk_params p;
	char file[PATH_MAX];
	struct loop_tgt_data *tgt_data = (struct loop_tgt_data*)dev->tgt.tgt_data;
	struct stat sb;

	ret = ublk_json_read_target_str_info(cdev, "backing_file", file);
	if (ret < 0) {
		ublk_err( "%s: backing file can't be retrieved from jbuf %d\n",
				__func__, ret);
		return ret;
	}

	ret = ublk_json_read_target_ulong_info(cdev, "direct_io",
			&direct_io);
	if (ret) {
		ublk_err( "%s: read target direct_io failed %d\n",
				__func__, ret);
		return ret;
	}

	ret = ublk_json_read_target_ulong_info(cdev, "offset",
			&tgt_data->offset);
	if (ret) {
		ublk_err( "%s: read target offset failed %d\n",
				__func__, ret);
		return ret;
	}

	ret = ublk_json_read_params(&p, cdev);
	if (ret) {
		ublk_err( "%s: read ublk params failed %d\n",
				__func__, ret);
		return ret;
	}

	fd = open(file, O_RDWR);
	if (fd < 0) {
		ublk_err( "%s: backing file %s can't be opened\n",
				__func__, file);
		return fd;
	}

	if (fstat(fd, &sb) < 0) {
		ublk_err( "%s: unable to stat %s\n",
				  __func__, file);
		return -1;
	}

	tgt_data->block_device = S_ISBLK(sb.st_mode);

	if (direct_io)
		fcntl(fd, F_SETFL, O_DIRECT);

	ublksrv_tgt_set_io_data_size(tgt);
	tgt->dev_size = p.basic.dev_sectors << 9;
	tgt->tgt_ring_depth = info->queue_depth;
	tgt->nr_fds = 1;
	tgt->fds[1] = fd;

	tgt_data->auto_zc = info->flags & UBLK_F_AUTO_BUF_REG;
	tgt_data->zero_copy = info->flags & UBLK_F_SUPPORT_ZERO_COPY;
	tgt_data->user_copy = info->flags & UBLK_F_USER_COPY;
	tgt_data->shmem_zc = info->flags & UBLK_F_SHMEM_ZC;
	if (tgt_data->zero_copy || tgt_data->user_copy)
		tgt->tgt_ring_depth *= 2;

	return 0;
}

static int loop_recover_tgt(struct ublksrv_dev *dev, int type)
{
	dev->tgt.tgt_data = calloc(sizeof(struct loop_tgt_data), 1);

	return loop_setup_tgt(dev, type);
}

enum {
	LOOP_OPT_LOGICAL_BS = 256,
	LOOP_OPT_PHYSICAL_BS,
};

/*
 * The offset alignment O_DIRECT needs on this backing file, as the
 * filesystem reports it, or -1 when it reports none.  *mem_align is set to
 * the alignment the user buffer needs.  Both are requirements rather than
 * preferences, so neither may be lowered.
 */
static int loop_dio_align(int fd, unsigned int *mem_align)
{
	*mem_align = 0;

#ifdef STATX_DIOALIGN
	struct statx stx;

	/* a zero memory alignment means the file can't do direct IO at all */
	if (!statx(fd, "", AT_EMPTY_PATH, STATX_DIOALIGN, &stx) &&
			(stx.stx_mask & STATX_DIOALIGN)) {
		*mem_align = stx.stx_dio_mem_align;
		return stx.stx_dio_mem_align ?
			(int)stx.stx_dio_offset_align : 0;
	}
#endif
	return -1;
}

/* a block size in bytes, which has to be a power of two */
static int loop_parse_block_size(const char *arg, unsigned int *bs)
{
	unsigned long val;
	char *end;

	val = strtoul(arg, &end, 0);
	if (end == arg || *end != '\0' || !val || val > (1UL << 30))
		return -EINVAL;
	if (val & (val - 1))
		return -EINVAL;

	*bs = (unsigned int)val;
	return 0;
}

static int loop_init_tgt(struct ublksrv_dev *dev, int type, int argc, char
		*argv[])
{
	const struct ublksrv_ctrl_dev *cdev = ublksrv_get_ctrl_dev(dev);
	const struct ublksrv_ctrl_dev_info *info =
		ublksrv_ctrl_get_dev_info(cdev);
	int buffered_io = 0;
	int fs_hint = 0;
	static const struct option lo_longopts[] = {
		{ "file",		1,	NULL, 'f' },
		{ "buffered_io",	no_argument, &buffered_io, 1},
		{ "offset",		required_argument, NULL, 'o'},
		{ "logical-block-size",	required_argument, NULL,
			LOOP_OPT_LOGICAL_BS },
		{ "physical-block-size", required_argument, NULL,
			LOOP_OPT_PHYSICAL_BS },
		{ "block-size-from-fs-hint", no_argument, &fs_hint, 1},
		{ NULL }
	};
	unsigned long long bytes;
	struct stat st;
	int fd, opt;
	char *file = NULL;
	struct ublksrv_tgt_base_json tgt_json = { 0 };
	struct ublk_params p = {
		.types = UBLK_PARAM_TYPE_BASIC | UBLK_PARAM_TYPE_DISCARD |
			UBLK_PARAM_TYPE_DMA_ALIGN,
		.basic = {
			.attrs                  = UBLK_ATTR_VOLATILE_CACHE | UBLK_ATTR_FUA,
			.logical_bs_shift	= 9,
			.physical_bs_shift	= 12,
			.io_opt_shift	= 12,
			.io_min_shift	= 9,
			.max_sectors		= info->max_io_buf_bytes >> 9,
		},

		.discard = {
			.max_discard_sectors	= UINT_MAX >> 9,
			.max_discard_segments	= 1,
		},
		.dma = {
			.alignment = 511,
		},
	};
	bool can_discard = false;
	unsigned long offset = 0;
	unsigned int lbs = 0, pbs = 0, hint_bs = 0;
	unsigned int page_size = (unsigned int)sysconf(_SC_PAGESIZE);
	int backing_align = -1;
	unsigned int dio_mem_align = 0;

	if (ublksrv_is_recovering(cdev))
		return loop_recover_tgt(dev, 0);

	strcpy(tgt_json.name, "loop");

	while ((opt = getopt_long(argc, argv, "-:f:o:",
				  lo_longopts, NULL)) != -1) {
		switch (opt) {
		case 'f':
			file = strdup(optarg);
			break;
		case 'o':
			offset = strtoul(optarg, NULL, 10);
			break;
		case LOOP_OPT_LOGICAL_BS:
			if (loop_parse_block_size(optarg, &lbs)) {
				ublk_err("%s: bad logical block size %s\n",
						__func__, optarg);
				return -EINVAL;
			}
			break;
		case LOOP_OPT_PHYSICAL_BS:
			if (loop_parse_block_size(optarg, &pbs)) {
				ublk_err("%s: bad physical block size %s\n",
						__func__, optarg);
				return -EINVAL;
			}
			break;
		}
	}

	if (!file)
		return -1;

	if (lbs && (lbs < 512 || lbs > page_size)) {
		ublk_err("%s: logical block size %u out of [512, %u]\n",
				__func__, lbs, page_size);
		return -EINVAL;
	}

	/* 256M is the largest physical block size NVMe can express */
	if (pbs && (pbs < 512 || ilog2(pbs) > 28)) {
		ublk_err("%s: physical block size %u out of [512, 256M]\n",
				__func__, pbs);
		return -EINVAL;
	}

	fd = open(file, O_RDWR);
	if (fd < 0) {
		ublk_err( "%s: backing file %s can't be opened\n",
				__func__, file);
		return -2;
	}

	if (fstat(fd, &st) < 0)
		return -2;

	/* a negative alignment means the filesystem doesn't say */
	if (S_ISREG(st.st_mode))
		backing_align = loop_dio_align(fd, &dio_mem_align);

	if (fs_hint && !lbs && S_ISBLK(st.st_mode))
		ublk_log("%s: %s is a block device, its own block size is used\n",
				__func__, file);

	if (fs_hint && !lbs && S_ISREG(st.st_mode)) {
		if (backing_align < 0) {
			ublk_log("%s: %s reports no direct IO alignment, buffered IO instead\n",
					__func__, file);
			buffered_io = 1;
		} else if (backing_align == 0) {
			ublk_log("%s: %s can't do direct IO, buffered IO instead\n",
					__func__, file);
			buffered_io = 1;
		} else if (backing_align > 0) {
			if (backing_align > (int)page_size ||
					(backing_align & (backing_align - 1))) {
				ublk_log("%s: %s needs %d byte alignment, buffered IO instead\n",
						__func__, file, backing_align);
				buffered_io = 1;
			} else {
				hint_bs = backing_align < 512 ? 512 : backing_align;
			}
		}
	}

	if (S_ISBLK(st.st_mode)) {
		unsigned int dev_lbs, dev_pbs;

		if (ioctl(fd, BLKGETSIZE64, &bytes) != 0)
			return -1;
		if (ioctl(fd, BLKSSZGET, &dev_lbs) != 0)
			return -1;
		if (ioctl(fd, BLKPBSZGET, &dev_pbs) != 0)
			return -1;
		backing_align = dev_lbs;
		p.basic.logical_bs_shift = ilog2(dev_lbs);
		p.basic.physical_bs_shift = ilog2(dev_pbs);
		can_discard = backing_supports_discard(file);
	} else if (S_ISREG(st.st_mode)) {
		bytes = st.st_size;
		can_discard = true;
		/*
		 * st_blksize is only a guess, and once the caller has given a
		 * logical block size it is not a better physical block size
		 * than the default either.
		 */
		if (!lbs && !hint_bs) {
			p.basic.logical_bs_shift = ilog2(st.st_blksize);
			p.basic.physical_bs_shift = ilog2(st.st_blksize);
		}
	} else {
		bytes = 0;
	}

	if (lbs)
		p.basic.logical_bs_shift = ilog2(lbs);
	else if (hint_bs)
		p.basic.logical_bs_shift = ilog2(hint_bs);

	if (lbs && !buffered_io && backing_align > 0 &&
			lbs < (unsigned int)backing_align) {
		ublk_err("%s: logical block size %u is below the %d bytes %s needs for direct IO\n",
				__func__, lbs, backing_align, file);
		return -EINVAL;
	}

	if (p.basic.physical_bs_shift < p.basic.logical_bs_shift)
		p.basic.physical_bs_shift = p.basic.logical_bs_shift;

	/*
	 * only a size guessed from st_blksize is capped at 4096, since
	 * st_blksize is a preferred IO size rather than an alignment.  An
	 * explicit size and the alignment the filesystem reports are real
	 * values, so they may go up to the page size.
	 */
	if (!buffered_io) {
		const char *why = NULL;

		if (!ublk_param_is_valid(&p,
					(lbs || hint_bs) ? ilog2(page_size) : 12))
			why = "block size can't be used";
		else if (fcntl(fd, F_SETFL, O_DIRECT))
			why = "can't be opened O_DIRECT";

		if (why && lbs) {
			ublk_err("%s: %s %s\n", __func__, file, why);
			return -EINVAL;
		}
		if (why) {
			ublk_log("%s: %s %s, buffered IO instead\n",
					__func__, file, why);
			buffered_io = 1;
		}
	}

	/*
	 * in case of buffered io, use common bs/pbs so that all FS
	 * image can be supported, but keep whatever the caller asked
	 * for: buffered io puts no alignment requirement on it.
	 */
	if (buffered_io && !lbs) {
		p.basic.logical_bs_shift = 9;
		p.basic.physical_bs_shift = 12;
	}

	/*
	 * The offset alignment alone is not enough: the user buffer has to be
	 * aligned as well, and with zero copy the request pages reach the
	 * backing file as they are.  Only ever tighten it: a filesystem that
	 * needs less than the 511 already declared costs nothing to over
	 * align, while one needing more gets IO errors without it.  And only
	 * where a block size was asked for, so the default path keeps the
	 * alignment it has always had.
	 */
	if (!buffered_io && (lbs || hint_bs) && dio_mem_align &&
			!(dio_mem_align & (dio_mem_align - 1))) {
		unsigned int align = dio_mem_align > page_size ?
			page_size : dio_mem_align;

		if (align - 1 > p.dma.alignment)
			p.dma.alignment = align - 1;
	}

	/* physical is resolved against the logical size actually used */
	if (pbs) {
		if (ilog2(pbs) < p.basic.logical_bs_shift) {
			ublk_err("%s: physical block size %u below logical %u\n",
					__func__, pbs,
					1U << p.basic.logical_bs_shift);
			return -EINVAL;
		}
		p.basic.physical_bs_shift = ilog2(pbs);
	} else if (p.basic.physical_bs_shift < p.basic.logical_bs_shift) {
		p.basic.physical_bs_shift = p.basic.logical_bs_shift;
	}

	if (bytes > 0) {
		unsigned long long offset_bytes = offset << 9;

		if (offset_bytes >= bytes) {
			ublk_err( "%s: offset %lu greater than device size %llu",
					  __func__, offset, bytes);
			return -2;
		}
		bytes -= offset_bytes;
	}

	tgt_json.dev_size = bytes;
	p.basic.dev_sectors = bytes >> 9;

	if (st.st_blksize && can_discard)
		p.discard.discard_granularity = st.st_blksize;
	else
		p.types &= ~UBLK_PARAM_TYPE_DISCARD;

	ublk_json_write_dev_info(cdev);
	ublk_json_write_target_base(cdev, &tgt_json);
	ublk_json_write_tgt_str(cdev, "backing_file", file);
	ublk_json_write_tgt_long(cdev, "direct_io", !buffered_io);
	ublk_json_write_tgt_ulong(cdev, "offset", offset);
	ublk_json_write_params(cdev, &p);

	close(fd);

	dev->tgt.tgt_data = calloc(sizeof(struct loop_tgt_data), 1);

	return loop_setup_tgt(dev, type);
}

static inline int loop_fallocate_mode(const struct ublksrv_io_desc *iod)
{
       __u16 ublk_op = ublksrv_get_op(iod);
       __u32 flags = ublksrv_get_flags(iod);
       int mode = FALLOC_FL_KEEP_SIZE;

       /* follow logic of linux kernel loop */
       if (ublk_op == UBLK_IO_OP_DISCARD) {
               mode |= FALLOC_FL_PUNCH_HOLE;
       } else if (ublk_op == UBLK_IO_OP_WRITE_ZEROES) {
               if (flags & UBLK_IO_F_NOUNMAP)
                       mode |= FALLOC_FL_ZERO_RANGE;
               else
                       mode |= FALLOC_FL_PUNCH_HOLE;
       } else {
               mode |= FALLOC_FL_ZERO_RANGE;
       }

       return mode;
}

static inline void lo_rw_handle_fua(struct io_uring_sqe *sqe,
		const struct ublksrv_io_desc *iod)
{
	if (ublksrv_get_op(iod) == UBLK_IO_OP_WRITE && (iod->op_flags & UBLK_IO_F_FUA))
		sqe->rw_flags |= RWF_DSYNC;
}

static int lo_rw_user_copy(const struct ublksrv_queue *q,
		const struct ublksrv_io_desc *iod, int tag,
		const struct loop_tgt_data *tgt_data)
{
	unsigned ublk_op = ublksrv_get_op(iod);
	struct io_uring_sqe *sqe[2];
	__u64 pos = ublk_pos(q->q_id, tag, 0);
	void *buf = ublksrv_queue_get_io_buf(q, tag);

	ublk_queue_alloc_sqes(q, sqe, 2);
	if (ublk_op == UBLK_IO_OP_READ) {
		/* read from backing file to io buffer */
		io_uring_prep_read(sqe[0], 1 /*fds[1]*/,
				buf,
				iod->nr_sectors << 9,
				(iod->start_sector + tgt_data->offset) << 9);
		io_uring_sqe_set_flags(sqe[0], IOSQE_FIXED_FILE | IOSQE_IO_LINK);
		sqe[0]->user_data = build_user_data(tag, ublk_op, 0, 1);

		/* copy io buffer to ublkc device */
		io_uring_prep_write(sqe[1], 0 /*fds[0]*/,
				buf, iod->nr_sectors << 9, pos);
		io_uring_sqe_set_flags(sqe[1], IOSQE_FIXED_FILE);
		/* bit63 marks us as tgt io */
		sqe[1]->user_data = build_user_data(tag, UBLK_USER_COPY_WRITE, 0, 1);
	} else {
		/* copy ublkc device data to io buffer */
		io_uring_prep_read(sqe[0], 0 /*fds[0]*/,
			buf, iod->nr_sectors << 9, pos);
		io_uring_sqe_set_flags(sqe[0], IOSQE_FIXED_FILE | IOSQE_IO_LINK);
		sqe[0]->user_data = build_user_data(tag, UBLK_USER_COPY_READ, 0, 1);

		/* write data in io buffer to backing file */
		io_uring_prep_write(sqe[1], 1 /*fds[1]*/,
			buf, iod->nr_sectors << 9,
			(iod->start_sector + tgt_data->offset) << 9);
		io_uring_sqe_set_flags(sqe[1], IOSQE_FIXED_FILE);
		lo_rw_handle_fua(sqe[1], iod);
		/* bit63 marks us as tgt io */
		sqe[1]->user_data = build_user_data(tag, ublk_op, 0, 1);
	}
	return 2;
}

/*
 * Shared memory zero-copy I/O: when UBLK_IO_F_SHMEM_ZC is set, the
 * request's data lives in a registered shared memory buffer. Decode
 * index + offset from iod->addr and use the server's mmap as the
 * I/O buffer for the backing file.
 */
static int lo_rw_shmem_zc(const struct ublksrv_queue *q,
		const struct ublksrv_io_desc *iod, int tag,
		const struct loop_tgt_data *tgt_data)
{
	unsigned ublk_op = ublksrv_get_op(iod);
	enum io_uring_op op = ublk_to_uring_fs_op(iod, false);
	__u32 shmem_idx = ublk_shmem_zc_index(iod->addr);
	__u32 shmem_off = ublk_shmem_zc_offset(iod->addr);
	struct io_uring_sqe *sqe[1];
	void *addr;

	addr = ublk_shmem_get_buf(shmem_idx, shmem_off);
	if (!addr)
		return -EINVAL;

	ublk_queue_alloc_sqes(q, sqe, 1);
	io_uring_prep_rw(op, sqe[0], 1 /*fds[1]*/,
			 addr, iod->nr_sectors << 9,
			 (iod->start_sector + tgt_data->offset) << 9);
	io_uring_sqe_set_flags(sqe[0], IOSQE_FIXED_FILE);
	lo_rw_handle_fua(sqe[0], iod);
	sqe[0]->user_data = build_user_data(tag, ublk_op, 0, 1);
	return 1;
}

static int lo_rw(const struct ublksrv_queue *q,
		const struct ublksrv_io_desc *iod, int tag,
		const struct loop_tgt_data *tgt_data)
{
	enum io_uring_op uring_op = ublk_to_uring_fs_op(iod, tgt_data->auto_zc);
	void *buf = tgt_data->auto_zc ? NULL : (void *)iod->addr;
	struct io_uring_sqe *sqe[1];

	ublk_queue_alloc_sqes(q, sqe, 1);
	io_uring_prep_rw(uring_op,
		sqe[0],
		1 /*fds[1]*/,
		buf,
		iod->nr_sectors << 9,
		(iod->start_sector + tgt_data->offset) << 9);
	if (tgt_data->auto_zc)
		sqe[0]->buf_index = tag;

	io_uring_sqe_set_flags(sqe[0], IOSQE_FIXED_FILE);
	lo_rw_handle_fua(sqe[0], iod);

	sqe[0]->user_data = build_user_data(tag, ublksrv_get_op(iod), 0, 1);
	return 1;
}

static int lo_rw_zero_copy(const struct ublksrv_queue *q,
		const struct ublksrv_io_desc *iod, int tag,
		const struct loop_tgt_data *tgt_data)
{
	unsigned ublk_op = ublksrv_get_op(iod);
	enum io_uring_op uring_op = ublk_to_uring_fs_op(iod, true);
	struct io_uring_sqe *sqe[3];

	ublk_queue_alloc_sqes(q, sqe, 3);

	io_uring_prep_buf_register(sqe[0], 0, tag, q->q_id, tag);
	sqe[0]->user_data = build_user_data(tag,
			ublk_cmd_op_nr(UBLK_U_IO_REGISTER_IO_BUF),
			0,
			1);
	sqe[0]->flags |= IOSQE_CQE_SKIP_SUCCESS | IOSQE_FIXED_FILE | IOSQE_IO_LINK;

	io_uring_prep_rw(uring_op,
			sqe[1],
			1 /*fds[1]*/,
			0,
			iod->nr_sectors << 9,
			(iod->start_sector + tgt_data->offset) << 9);
	sqe[1]->buf_index = tag;
	sqe[1]->flags |= IOSQE_FIXED_FILE | IOSQE_IO_LINK;
	sqe[1]->user_data = build_user_data(tag, ublk_op, 0, 1);

	io_uring_prep_buf_unregister(sqe[2], 0, tag, q->q_id, tag);
	sqe[2]->flags |= IOSQE_FIXED_FILE;
	sqe[2]->user_data = build_user_data(tag,
			ublk_cmd_op_nr(UBLK_U_IO_UNREGISTER_IO_BUF),
			0,
			1);

	// buf register is marked as IOSQE_CQE_SKIP_SUCCESS
	return 2;
}

static int loop_queue_tgt_rw(const struct ublksrv_queue *q,
		const struct ublksrv_io_desc *iod, int tag,
		const struct loop_tgt_data *data)
{
	/* shmem_zc: kernel matched pages, use shared buffer directly */
	if (iod->op_flags & UBLK_IO_F_SHMEM_ZC)
		return lo_rw_shmem_zc(q, iod, tag, data);
	/* auto_zc has top priority */
	if (data->auto_zc)
		return lo_rw(q, iod, tag, data);
	if (data->zero_copy)
		return lo_rw_zero_copy(q, iod, tag, data);
	if (data->user_copy)
		return lo_rw_user_copy(q, iod, tag, data);
	return lo_rw(q, iod, tag, data);
}

static int loop_handle_flush(const struct ublksrv_queue *q,
		const struct ublksrv_io_desc *iod, int tag)
{
	struct io_uring_sqe *sqe[1];
	unsigned ublk_op = ublksrv_get_op(iod);

	ublk_queue_alloc_sqes(q, sqe, 1);
	io_uring_prep_fsync(sqe[0],
			1 /*fds[1]*/,
			IORING_FSYNC_DATASYNC);
	io_uring_sqe_set_flags(sqe[0], IOSQE_FIXED_FILE);
	/* bit63 marks us as tgt io */
	sqe[0]->user_data = build_user_data(tag, ublk_op, 0, 1);

	return 1;
}

static int loop_handle_discard(const struct ublksrv_queue *q,
		const struct ublksrv_io_desc *iod, int tag,
		const struct loop_tgt_data *data)
{
	struct io_uring_sqe *sqe[1];
	unsigned ublk_op = ublksrv_get_op(iod);

	ublk_queue_alloc_sqes(q, sqe, 1);
	io_uring_prep_fallocate(sqe[0], 1 /*fds[1]*/,
				loop_fallocate_mode(iod),
				(iod->start_sector + data->offset) << 9,
				iod->nr_sectors << 9);
	io_uring_sqe_set_flags(sqe[0], IOSQE_FIXED_FILE);
	/* bit63 marks us as tgt io */
	sqe[0]->user_data = build_user_data(tag, ublk_op, 0, 1);
	return 1;
}

static int loop_queue_tgt_io(const struct ublksrv_queue *q,
		const struct ublk_io_data *data, int tag)
{
	const struct ublksrv_io_desc *iod = data->iod;
	unsigned ublk_op = ublksrv_get_op(iod);
	const struct loop_tgt_data *tgt_data = (struct loop_tgt_data*) q->dev->tgt.tgt_data;
	int ret;

	switch (ublk_op) {
	case UBLK_IO_OP_FLUSH:
		ret = loop_handle_flush(q, iod, tag);
		break;
	case UBLK_IO_OP_WRITE_ZEROES:
	case UBLK_IO_OP_DISCARD:
		ret = loop_handle_discard(q, iod, tag, tgt_data);
		break;
	case UBLK_IO_OP_READ:
	case UBLK_IO_OP_WRITE:
		ret = loop_queue_tgt_rw(q, iod, tag, tgt_data);
		break;
	default:
		ret = -EINVAL;
		break;
	}

	ublk_dbg(UBLK_DBG_IO, "%s: tag %d ublk io %x %llx %u\n", __func__, tag,
			iod->op_flags, iod->start_sector, iod->nr_sectors << 9);
	return ret;
}

static co_io_job __loop_handle_io_async(const struct ublksrv_queue *q,
		const struct ublk_io_data *data, int tag)
{
	struct ublk_io_tgt *io = __ublk_get_io_tgt_data(data);
	int ret;

 again:
	ret = loop_queue_tgt_io(q, data, tag);
	if (ret > 0) {
		int io_res = 0;
		while (ret-- > 0) {
			int res;

			co_await__suspend_always(tag);
			res = ublksrv_tgt_process_cqe(io, &io_res);
			if (res < 0 && io_res >= 0)
				io_res = res;
		}
		if (io_res == -EAGAIN)
			goto again;
		ublksrv_complete_io(q, tag, io_res);
	} else if (ret < 0) {
		ublk_err( "fail to queue io %d, ret %d\n", tag, tag);
	} else {
		ublk_err( "no sqe %d\n", tag);
	}
}

static int loop_handle_io_async(const struct ublksrv_queue *q,
		const struct ublk_io_data *data)
{
	struct ublk_io_tgt *io = __ublk_get_io_tgt_data(data);
	const struct loop_tgt_data *tgt_data = (struct loop_tgt_data*) q->dev->tgt.tgt_data;

	if (tgt_data->block_device && ublksrv_get_op(data->iod) == UBLK_IO_OP_DISCARD) {
		__u64 r[2];
		int res;

		io_uring_submit(q->ring_ptr);

		r[0] = (data->iod->start_sector + tgt_data->offset) << 9;
		r[1] = data->iod->nr_sectors << 9;
		res = ioctl(q->dev->tgt.fds[1], BLKDISCARD, &r);
		ublksrv_complete_io(q, data->tag, res);
	} else {
		io->co = __loop_handle_io_async(q, data, data->tag);
	}
	return 0;
}

static void loop_tgt_io_done(const struct ublksrv_queue *q,
		const struct ublk_io_data *data,
		const struct io_uring_cqe *cqe)
{
	ublksrv_tgt_io_done(q, data, cqe);
}

static void loop_deinit_tgt(const struct ublksrv_dev *dev)
{
	fsync(dev->tgt.fds[1]);
	close(dev->tgt.fds[1]);
	free(dev->tgt.tgt_data);
}

static void loop_cmd_usage()
{
	printf("\t-f backing_file [--buffered_io] [--offset NUM]\n");
	printf("\t\t[--logical-block-size BYTES] [--physical-block-size BYTES]\n");
	printf("\t\t[--block-size-from-fs-hint]\n");
	printf("\t\tdefault is direct IO to backing file\n");
	printf("\t\toffset skips first NUM sectors on backing file\n");
	printf("\t\tblock sizes are powers of two, logical up to the page size;\n");
	printf("\t\tboth default to the backing file's st_blksize\n");
	printf("\t\t--block-size-from-fs-hint takes the logical one from the\n");
	printf("\t\tfilesystem, and uses buffered IO when it can't be used\n");
}

static const struct ublksrv_tgt_type  loop_tgt_type = {
	.handle_io_async = loop_handle_io_async,
	.tgt_io_done = loop_tgt_io_done,
	.usage_for_add = loop_cmd_usage,
	.init_tgt = loop_init_tgt,
	.deinit_tgt	=  loop_deinit_tgt,
	.name	=  "loop",
};

int main(int argc, char *argv[])
{
	return ublksrv_main(&loop_tgt_type, argc, argv);
}
