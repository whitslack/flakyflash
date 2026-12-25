#include "exfat.h"

#include <algorithm>
#include <bit>
#include <cassert>
#include <climits>
#include <iomanip>
#include <stdexcept>

#include "common/page_align.h"


namespace exfat {


void timestamp_to_tm(struct tm &tm, Timestamp timestamp) noexcept {
	tm.tm_sec = ((timestamp >> DOUBLE_SECONDS_SHIFT) & (1u << DOUBLE_SECONDS_WIDTH) - 1) * 2;
	tm.tm_min = (timestamp >> MINUTE_SHIFT) & (1u << MINUTE_WIDTH) - 1;
	tm.tm_hour = (timestamp >> HOUR_SHIFT) & (1u << HOUR_WIDTH) - 1;
	tm.tm_mday = (timestamp >> DAY_SHIFT) & (1u << DAY_WIDTH) - 1;
	tm.tm_mon = ((timestamp >> MONTH_SHIFT) & (1u << MONTH_WIDTH) - 1) - 1;
	tm.tm_year = ((timestamp >> YEAR_SHIFT) & (1u << YEAR_WIDTH) - 1) + 80;
	tm.tm_wday = -1;
	tm.tm_yday = -1;
	tm.tm_isdst = -1;
}

Timestamp timestamp_from_tm(const struct tm &tm) noexcept {
	return Timestamp {
		(static_cast<unsigned>(tm.tm_sec) / 2 & (1u << DOUBLE_SECONDS_WIDTH) - 1) << DOUBLE_SECONDS_SHIFT |
		(static_cast<unsigned>(tm.tm_min) & (1u << MINUTE_WIDTH) - 1) << MINUTE_SHIFT |
		(static_cast<unsigned>(tm.tm_hour) & (1u << HOUR_WIDTH) - 1) << HOUR_SHIFT |
		(static_cast<unsigned>(tm.tm_mday) & (1u << DAY_WIDTH) - 1) << DAY_SHIFT |
		(static_cast<unsigned>(tm.tm_mon) + 1 & (1u << MONTH_WIDTH) - 1) << MONTH_SHIFT |
		(static_cast<unsigned>(tm.tm_year) - 80 & (1u << YEAR_WIDTH) - 1) << YEAR_SHIFT
	};
}


void BootSector::validate() const {
	if (boot_sector_signature[0] != std::byte { 0x55 } || boot_sector_signature[1] != std::byte { 0xAA }) {
		throw std::runtime_error("invalid BootSignature");
	}
	if (std::memcmp(file_system_name, "EXFAT   ", 8) != 0) {
		throw std::runtime_error("invalid FileSystemName");
	}
	if (+version < 0x0100 || +version >> 8 > 99 || (+version & 0xFF) > 99) {
		throw std::runtime_error("invalid FileSystemRevision");
	}
	if (jump_instruction[0] != std::byte { 0xEB } || jump_instruction[1] != std::byte { 0x76 } || jump_instruction[2] != std::byte { 0x90 }) {
		throw std::runtime_error("invalid JumpBoot");
	}
	if (std::any_of(std::begin(must_be_zero), std::end(must_be_zero), &std::to_integer<unsigned>)) {
		throw std::runtime_error("MustBeZero bytes are not all zero");
	}
	if (bytes_per_logical_sector_shift < 9 || bytes_per_logical_sector_shift > 12) {
		throw std::runtime_error("invalid BytesPerSectorShift");
	}
	if (logical_sectors_per_cluster_shift > 25 - bytes_per_logical_sector_shift) {
		throw std::runtime_error("invalid SectorsPerClusterShift");
	}
	if (fats < 1 || fats > 2) {
		throw std::runtime_error("invalid NumberOfFats");
	}
	if (!!(volume_flags & VolumeFlags::ACTIVE_FAT) && fats != 2) {
		throw std::runtime_error("invalid ActiveFat");
	}
	if (+total_logical_sectors < uint64_t(1) << 20 - bytes_per_logical_sector_shift) {
		throw std::runtime_error("invalid VolumeLength");
	}
	if (+reserved_logical_sectors < 24) {
		throw std::runtime_error("invalid FatOffset");
	}
	if (+logical_sectors_per_fat < (uint64_t { +total_data_clusters } + 2) * sizeof(uint32_t) + ((1u << bytes_per_logical_sector_shift) - 1) >> bytes_per_logical_sector_shift) {
		throw std::runtime_error("invalid FatLength");
	}
	if (+data_start_lsn < +reserved_logical_sectors + uint64_t { +logical_sectors_per_fat } * fats) {
		throw std::runtime_error("invalid ClusterHeapOffset");
	}
	if (+total_data_clusters != std::min(+total_logical_sectors - +data_start_lsn >> logical_sectors_per_cluster_shift, (uint64_t(1) << 32) - 11)) {
		throw std::runtime_error("invalid ClusterCount");
	}
	if (+root_dir_start_cluster < 2 || +root_dir_start_cluster > +total_data_clusters + 1) {
		throw std::runtime_error("invalid FirstClusterOfRootDirectory");
	}
	if (percent_in_use > 100 && percent_in_use != 0xFF) {
		throw std::runtime_error("invalid PercentInUse");
	}
}

void GenericPrimaryDirectoryEntry::validate_benign() const {
	assert((entry_type & +TYPE_IMPORTANCE_MASK) == BENIGN);
	if (!!(flags & GeneralPrimaryFlags::ALLOC_POSSIBLE)) {
		if (!!(flags & GeneralPrimaryFlags::NO_FAT_CHAIN) && !first_cluster || first_cluster == 1) {
			throw std::runtime_error("invalid FirstCluster in primary DirectoryEntry");
		}
		if (data_length ? !first_cluster : !!(flags & GeneralPrimaryFlags::NO_FAT_CHAIN)) {
			throw std::runtime_error("invalid DataLength in primary DirectoryEntry");
		}
	}
	else if (!!(flags & GeneralPrimaryFlags::NO_FAT_CHAIN)) {
		throw std::runtime_error("invalid GeneralPrimaryFlags in primary DirectoryEntry");
	}
}

void GenericSecondaryDirectoryEntry::validate_benign() const {
	assert((entry_type & +TYPE_IMPORTANCE_MASK) == BENIGN);
	if (!!(flags & GeneralSecondaryFlags::ALLOC_POSSIBLE)) {
		if (!!(flags & GeneralSecondaryFlags::NO_FAT_CHAIN) && !first_cluster || first_cluster == 1) {
			throw std::runtime_error("invalid FirstCluster in secondary DirectoryEntry");
		}
		if (data_length ? !first_cluster : !!(flags & GeneralSecondaryFlags::NO_FAT_CHAIN)) {
			throw std::runtime_error("invalid DataLength in secondary DirectoryEntry");
		}
	}
	else if (!!(flags & GeneralSecondaryFlags::NO_FAT_CHAIN)) {
		throw std::runtime_error("invalid GeneralSecondaryFlags in secondary DirectoryEntry");
	}
}

void AllocationBitmapDirectoryEntry::validate() const {
	if (+first_cluster < 2) {
		throw std::runtime_error("invalid FirstCluster in Allocation Bitmap DirectoryEntry");
	}
	if (!data_length) {
		throw std::runtime_error("invalid DataLength in Allocation Bitmap DirectoryEntry");
	}
}

void UpcaseTableDirectoryEntry::validate() const {
	if (+first_cluster < 2) {
		throw std::runtime_error("invalid FirstCluster in Up-case Table DirectoryEntry");
	}
	if (!data_length) {
		throw std::runtime_error("invalid DataLength in Up-case Table DirectoryEntry");
	}
}

void VolumeLabelDirectoryEntry::validate() const {
	if (char_count > 11) {
		throw std::runtime_error("invalid CharacterCount in Volume Label DirectoryEntry");
	}
}

void FileDirectoryEntry::validate() const {
	// TODO
}

void VolumeGUIDDirectoryEntry::validate() const {
	if (secondary_count != 0) {
		throw std::runtime_error("invalid SecondaryCount in Volume GUID DirectoryEntry");
	}
	if (!!(flags & (GeneralPrimaryFlags::ALLOC_POSSIBLE | GeneralPrimaryFlags::NO_FAT_CHAIN))) {
		throw std::runtime_error("invalid GeneralPrimaryFlags in Volume GUID DirectoryEntry");
	}
	if (std::none_of(volume_guid.begin(), volume_guid.end(), &std::to_integer<unsigned>)) {
		throw std::runtime_error("invalid VolumeGuid in Volume GUID DirectoryEntry");
	}
}

void StreamExtensionDirectoryEntry::validate() const {
	if (!(flags & GeneralSecondaryFlags::ALLOC_POSSIBLE)) {
		throw std::runtime_error("invalid GeneralSecondaryFlags in Stream Extension DirectoryEntry");
	}
	if (name_length == 0) {
		throw std::runtime_error("invalid NameLength in Stream Extension DirectoryEntry");
	}
	if (+valid_data_length > +data_length) {
		throw std::runtime_error("invalid ValidDataLength in Stream Extension DirectoryEntry");
	}
	if (!!(flags & GeneralSecondaryFlags::NO_FAT_CHAIN) && !first_cluster || first_cluster == 1) {
		throw std::runtime_error("invalid FirstCluster in Stream Extension DirectoryEntry");
	}
	if (data_length ? !first_cluster : !!(flags & GeneralSecondaryFlags::NO_FAT_CHAIN)) {
		throw std::runtime_error("invalid DataLength in Stream Extension DirectoryEntry");
	}
}

void FileNameDirectoryEntry::validate() const {
	if (!!(flags & (GeneralSecondaryFlags::ALLOC_POSSIBLE | GeneralSecondaryFlags::NO_FAT_CHAIN))) {
		throw std::runtime_error("invalid GeneralSecondaryFlags in File Name DirectoryEntry");
	}
}

void VendorExtensionDirectoryEntry::validate() const {
	if (!!(flags & (GeneralSecondaryFlags::ALLOC_POSSIBLE | GeneralSecondaryFlags::NO_FAT_CHAIN))) {
		throw std::runtime_error("invalid GeneralSecondaryFlags in Vendor Extension DirectoryEntry");
	}
	if (std::none_of(vendor_guid.begin(), vendor_guid.end(), &std::to_integer<unsigned>)) {
		throw std::runtime_error("invalid VendorGuid in Vendor Extension DirectoryEntry");
	}
}

void VendorAllocationDirectoryEntry::validate() const {
	if (!(flags & GeneralSecondaryFlags::ALLOC_POSSIBLE)) {
		throw std::runtime_error("invalid GeneralSecondaryFlags in Vendor Allocation DirectoryEntry");
	}
	if (std::none_of(vendor_guid.begin(), vendor_guid.end(), &std::to_integer<unsigned>)) {
		throw std::runtime_error("invalid VendorGuid in Vendor Allocation DirectoryEntry");
	}
	if (!!(flags & GeneralSecondaryFlags::NO_FAT_CHAIN) && !first_cluster || first_cluster == 1) {
		throw std::runtime_error("invalid FirstCluster in Vendor Allocation DirectoryEntry");
	}
	if (data_length ? !first_cluster : !!(flags & GeneralSecondaryFlags::NO_FAT_CHAIN)) {
		throw std::runtime_error("invalid DataLength in Vendor Allocation DirectoryEntry");
	}
}

void DirectoryEntry::validate() const {
	switch (generic.entry_type) {
		case ALLOC_BITMAP:
			return alloc_bitmap.validate();
		case UPCASE_TABLE:
			return upcase_table.validate();
		case VOLUME_LABEL:
			return volume_label.validate();
		case exfat::FILE:
			return file.validate();
		case VOLUME_GUID:
			return volume_guid.validate();
		case STREAM_EXTENSION:
			return stream_extension.validate();
		case FILE_NAME:
			return file_name.validate();
		case VENDOR_EXTENSION:
			return vendor_extension.validate();
		case VENDOR_ALLOC:
			return vendor_alloc.validate();
		default:
			switch (generic.entry_type & +TYPE_CATEGORY_MASK) {
				case PRIMARY:
					if ((generic_primary.entry_type & +TYPE_IMPORTANCE_MASK) == CRITICAL) {
						throw std::runtime_error("invalid EntryType in critical primary DirectoryEntry");
					}
					generic_primary.validate_benign();
					break;
				case SECONDARY:
					if ((generic_secondary.entry_type & +TYPE_IMPORTANCE_MASK) == CRITICAL) {
						throw std::runtime_error("invalid EntryType in critical secondary DirectoryEntry");
					}
					generic_secondary.validate_benign();
					break;
				default:
					assert(0);
					_unreachable;
			}
			break;
	}
}

bool DirectoryEntry::alloc_possible() const noexcept {
	switch (generic.entry_type) {
		case ALLOC_BITMAP:
			return alloc_bitmap.alloc_possible();
		case UPCASE_TABLE:
			return upcase_table.alloc_possible();
		case VOLUME_LABEL:
			return volume_label.alloc_possible();
		case exfat::FILE:
			return file.alloc_possible();
		case VOLUME_GUID:
			return volume_guid.alloc_possible();
		case STREAM_EXTENSION:
			return stream_extension.alloc_possible();
		case FILE_NAME:
			return file_name.alloc_possible();
		case VENDOR_EXTENSION:
			return vendor_extension.alloc_possible();
		case VENDOR_ALLOC:
			return vendor_alloc.alloc_possible();
		default:
			assert((generic.entry_type & +TYPE_CATEGORY_MASK) == SECONDARY);
			return generic_secondary.alloc_possible();
	}
}

bool DirectoryEntry::no_fat_chain() const noexcept {
	switch (generic.entry_type) {
		case ALLOC_BITMAP:
			return alloc_bitmap.no_fat_chain();
		case UPCASE_TABLE:
			return upcase_table.no_fat_chain();
		case VOLUME_LABEL:
			return volume_label.no_fat_chain();
		case exfat::FILE:
			return file.no_fat_chain();
		case VOLUME_GUID:
			return volume_guid.no_fat_chain();
		case STREAM_EXTENSION:
			return stream_extension.no_fat_chain();
		case FILE_NAME:
			return file_name.no_fat_chain();
		case VENDOR_EXTENSION:
			return vendor_extension.no_fat_chain();
		case VENDOR_ALLOC:
			return vendor_alloc.no_fat_chain();
		default:
			assert((generic.entry_type & +TYPE_CATEGORY_MASK) == SECONDARY);
			return generic_secondary.no_fat_chain();
	}
}

uint32_t DirectoryEntry::first_cluster() const noexcept {
	switch (generic.entry_type) {
		case ALLOC_BITMAP:
			return +alloc_bitmap.first_cluster;
		case UPCASE_TABLE:
			return +upcase_table.first_cluster;
		case STREAM_EXTENSION:
			return +stream_extension.first_cluster;
		case VENDOR_ALLOC:
			return +vendor_alloc.first_cluster;
		default:
			assert(0);
			_unreachable;
	}
}

uint64_t DirectoryEntry::data_length() const noexcept {
	switch (generic.entry_type) {
		case ALLOC_BITMAP:
			return +alloc_bitmap.data_length;
		case UPCASE_TABLE:
			return +upcase_table.data_length;
		case STREAM_EXTENSION:
			return +stream_extension.data_length;
		case VENDOR_ALLOC:
			return +vendor_alloc.data_length;
		default:
			assert(0);
			_unreachable;
	}
}

void DirectoryEntrySet::validate(const struct BootSector &bs, bool in_root_dir) const {
	assert((primary.generic.entry_type & +TYPE_CATEGORY_MASK) == PRIMARY);
	switch (primary.generic_primary.entry_type) {
		case ALLOC_BITMAP:
			if (!in_root_dir) {
				throw std::runtime_error("Allocation Bitmap DirectoryEntry invalid outside root directory");
			}
			if (!!(primary.alloc_bitmap.flags & BitmapFlags::BITMAP_ID) && bs.fats == 1) {
				throw std::runtime_error("invalid BitmapFlags in Allocation Bitmap DirectoryEntry");
			}
			break;
		case UPCASE_TABLE:
			if (!in_root_dir) {
				throw std::runtime_error("Up-case Table DirectoryEntry invalid outside root directory");
			}
			break;
		case VOLUME_LABEL:
			if (!in_root_dir) {
				throw std::runtime_error("Volume Label DirectoryEntry invalid outside root directory");
			}
			break;
		case VOLUME_GUID:
			if (!in_root_dir) {
				throw std::runtime_error("Volume GUID DirectoryEntry invalid outside root directory");
			}
			break;
		case exfat::FILE: {
			auto itr = secondaries.begin();
			if (itr == secondaries.end() || itr->generic_secondary.entry_type != STREAM_EXTENSION) {
				throw std::runtime_error("no Stream Extension DirectoryEntry follows File DirectoryEntry");
			}
			if (!!(primary.file.attributes & FileAttributes::DIRECTORY)) {
				if (+itr->stream_extension.data_length > 256 << 20) {
					throw std::runtime_error("invalid DataLength in directory Stream Extension DirectoryEntry");
				}
				if (itr->stream_extension.valid_data_length != itr->stream_extension.data_length) {
					throw std::runtime_error("invalid ValidDataLength in directory Stream Extension DirectoryEntry");
				}
			}
			const size_t name_length = itr->stream_extension.name_length, name_count = (name_length + 14) / 15;
			++itr;
			if (static_cast<size_t>(std::find_if(itr, secondaries.end(), [](const DirectoryEntry &secondary) { return secondary.generic_secondary.entry_type != FILE_NAME; }) - itr) != name_count) {
				throw std::runtime_error("invalid number of File Name DirectoryEntry following File DirectoryEntry");
			}
			if (!std::all_of(itr, itr + name_count, [rem = name_length](const DirectoryEntry &secondary) mutable {
				for (size_t i = 0; rem && i < std::size(secondary.file_name.file_name); ++i, --rem) {
					static constexpr bool valid[0x80 - 0x20] = {
						/*20*/1, /*21*/1, /*22*/0, /*23*/1, /*24*/1, /*25*/1, /*26*/1, /*27*/1,
						/*28*/1, /*29*/1, /*2A*/0, /*2B*/1, /*2C*/1, /*2D*/1, /*2E*/1, /*2F*/0,
						/*30*/1, /*31*/1, /*32*/1, /*33*/1, /*34*/1, /*35*/1, /*36*/1, /*37*/1,
						/*38*/1, /*39*/1, /*3A*/0, /*3B*/1, /*3C*/0, /*3D*/1, /*3E*/0, /*3F*/0,
						/*40*/1, /*41*/1, /*42*/1, /*43*/1, /*44*/1, /*45*/1, /*46*/1, /*47*/1,
						/*48*/1, /*49*/1, /*4A*/1, /*4B*/1, /*4C*/1, /*4D*/1, /*4E*/1, /*4F*/1,
						/*50*/1, /*51*/1, /*52*/1, /*53*/1, /*54*/1, /*55*/1, /*56*/1, /*57*/1,
						/*58*/1, /*59*/1, /*5A*/1, /*5B*/1, /*5C*/0, /*5D*/1, /*5E*/1, /*5F*/1,
						/*60*/1, /*61*/1, /*62*/1, /*63*/1, /*64*/1, /*65*/1, /*66*/1, /*67*/1,
						/*68*/1, /*69*/1, /*6A*/1, /*6B*/1, /*6C*/1, /*6D*/1, /*6E*/1, /*6F*/1,
						/*70*/1, /*71*/1, /*72*/1, /*73*/1, /*74*/1, /*75*/1, /*76*/1, /*77*/1,
						/*78*/1, /*79*/1, /*7A*/1, /*7B*/1, /*7C*/0, /*7D*/1, /*7E*/1, /*7F*/1,
					};
					unsigned c = +secondary.file_name.file_name[i] - 0x20;
					if (c >= std::size(valid) || !valid[c]) {
						return false;
					}
				}
				return true;
			})) {
				throw std::runtime_error("invalid FileName in File Name DirectoryEntry");
			}
			for (itr += name_count; itr != secondaries.end(); ++itr) {
				switch (itr->generic_secondary.entry_type) {
					case STREAM_EXTENSION:
						throw std::runtime_error("invalid placement of Stream Extension DirectoryEntry");
					case FILE_NAME:
						throw std::runtime_error("invalid placement of File Name DirectoryEntry");
					default:
						break;
				}
			}
			break;
		}
		default:
			break;
	}
}

std::u16string DirectoryEntrySet::file_name() const {
	assert(primary.generic.entry_type == exfat::FILE);
	std::u16string file_name;
	auto itr = secondaries.begin();
	assert(itr->generic.entry_type == STREAM_EXTENSION);
	size_t name_length = itr->stream_extension.name_length;
	file_name.reserve(name_length);
	while (++itr != secondaries.end()) {
		assert(itr->generic.entry_type == FILE_NAME);
		file_name.append_range(std::span(itr->file_name.file_name, std::min<size_t>(name_length - file_name.size(), 15)) | std::views::transform(&le<char16_t>::operator+));
	}
	return file_name;
}


template <std::integral T, std::input_iterator Itr, std::sentinel_for<Itr> End> requires std::is_trivial_v<typename std::iterator_traits<Itr>::value_type>
static inline T _pure checksum(T checksum, Itr begin, End end) {
	while (begin != end) {
		checksum = static_cast<T>(std::rotr(checksum, 1) + static_cast<T>(*begin++));
	}
	return checksum;
}

template <std::integral T, std::ranges::input_range R> requires std::is_trivial_v<std::ranges::range_value_t<R>>
static inline T _pure checksum(T checksum, R &&range) {
	return exfat::checksum(checksum, std::ranges::begin(range), std::ranges::end(range));
}

uint32_t boot_checksum(std::span<const std::byte> boot_region) noexcept {
	auto ret = checksum<uint32_t>(0, boot_region.begin(), boot_region.begin() + offsetof(BootSector, volume_flags));
	ret = checksum(ret, boot_region.begin() + offsetof(BootSector, bytes_per_logical_sector_shift), boot_region.begin() + offsetof(BootSector, percent_in_use));
	return checksum(ret, boot_region.begin() + offsetof(BootSector, reserved), boot_region.end());
}

uint16_t entry_set_checksum(const struct GenericPrimaryDirectoryEntry &primary, std::span<const DirectoryEntry> secondaries) noexcept {
	auto primary_bytes = reinterpret_cast<const std::byte *>(&primary);
	auto ret = checksum<uint16_t>(0, primary_bytes, primary_bytes + offsetof(GenericPrimaryDirectoryEntry, set_checksum));
	ret = checksum(ret, primary_bytes + offsetof(GenericPrimaryDirectoryEntry, flags), primary_bytes + sizeof primary);
	return checksum(ret, as_bytes(secondaries));
}

uint32_t table_checksum(std::span<const std::byte> table) noexcept {
	return checksum<uint32_t>(0, table);
}

uint16_t name_hash(std::span<const le<char16_t>> file_name) noexcept {
	return checksum<uint16_t>(0, as_bytes(file_name));
}


void ClusterChainExtentIterator::scan_extent() {
	uint32_t begin = next_cluster, end = next_cluster;
	if (~next_cluster) {
		do {
			if (next_cluster < 2 || next_cluster - 2 >= fat.size()) {
				throw std::runtime_error("invalid cluster reference in FAT");
			}
		} while ((next_cluster = +fat[next_cluster]) == ++end);
	}
	extent = { begin, end };
}


_nodiscard const union DirectoryEntry * Directory::next_entry() {
	if (!buffer.grem()) {
		buffer.clear();
		ssize_t r = source.read(buffer.pptr, buffer.prem());
		if (r <= 0) {
			return nullptr;
		}
		buffer.pptr += r;
		if (auto n = static_cast<size_t>(r) % sizeof(union DirectoryEntry)) {
			source.read_fully(buffer.pptr, n);
			buffer.pptr += n;
		}
	}
	auto ret = reinterpret_cast<const union DirectoryEntry *>(buffer.gptr);
	if (ret->generic.entry_type == EntryType { }) { // end of directory
		return nullptr;
	}
	buffer.gptr += sizeof(union DirectoryEntry);
	if (ret->generic.entry_type & +IN_USE) {
		ret->validate();
	}
	return ret;
}

_nodiscard DirectoryEntrySet Directory::next_entry_set() {
	DirectoryEntrySet ret;
	for (;;) {
		auto primary_ptr = this->next_entry();
		if (!primary_ptr) {
			return { { .generic = { } }, { } };
		}
		if (primary_ptr->generic.entry_type & +IN_USE) {
			ret.primary = *primary_ptr;
			break;
		}
	}
	if ((ret.primary.generic.entry_type & +TYPE_CATEGORY_MASK) == SECONDARY) {
		throw std::runtime_error("secondary DirectoryEntry invalid outside directory entry set");
	}
	switch (ret.primary.generic_primary.entry_type) {
		case ALLOC_BITMAP:
		case UPCASE_TABLE:
		case VOLUME_LABEL:
			break;
		default:
			ret.secondaries.reserve(ret.primary.generic_primary.secondary_count);
			for (unsigned count = ret.primary.generic_primary.secondary_count; count; --count) {
				auto secondary = this->next_entry();
				if (!secondary) {
					throw std::runtime_error("truncated directory entry set");
				}
				if (!(secondary->generic.entry_type & +IN_USE)) {
					throw std::runtime_error("unused DirectoryEntry invalid in directory entry set");
				}
				if ((secondary->generic.entry_type & +TYPE_CATEGORY_MASK) == PRIMARY) {
					throw std::runtime_error("primary DirectoryEntry not first in directory entry set");
				}
				ret.secondaries.emplace_back(*secondary);
			}
			if (entry_set_checksum(ret.primary.generic_primary, ret.secondaries) != ret.primary.generic_primary.set_checksum) {
				throw std::runtime_error("invalid SetChecksum in primary DirectoryEntry");
			}
			break;
	}
	return ret;
}


FileSystem::FileSystem(FileDescriptor dev_fd, off_t bs_offset)
	:	dev_fd(std::move(dev_fd)), bs_offset(bs_offset)
{
	bs = std::make_unique<struct BootSector>();
	this->dev_fd.pread_fully(bs.get(), sizeof *bs, bs_offset);
	try {
		bs->validate();
	}
	catch (const std::runtime_error &e) {
		throw std::runtime_error(std::format("device does not contain a valid exFAT file system: {}", e.what()));
	}
	if (bs->version != 0x0100) {
		std::ostringstream oss;
		oss << "device contains exFAT revision " << (+bs->version >> 8) << '.' << std::setfill('0') << std::setw(2) << (+bs->version & 0xFF) << ", but this program understands only revision 1.00";
		throw std::runtime_error(std::move(oss).str());
	}
	if (!!(bs->volume_flags & VolumeFlags::VOLUME_DIRTY)) {
		throw std::runtime_error("file system is marked dirty");
	}

	{
		auto const bytes_per_logical_sector_shift = bs->bytes_per_logical_sector_shift;
		DynamicBuffer boot_regions(size_t(24) << bytes_per_logical_sector_shift);
		this->dev_fd.pread_fully(boot_regions.pptr, boot_regions.prem(), bs_offset);
		boot_regions.pptr = boot_regions.eptr;
		le<uint32_t> chk = boot_checksum({ boot_regions.gptr, boot_regions.gptr + (size_t(11) << bytes_per_logical_sector_shift) });
		if (!std::all_of(reinterpret_cast<const le<uint32_t> *>(boot_regions.gptr + (size_t(11) << bytes_per_logical_sector_shift)), reinterpret_cast<const le<uint32_t> *>(boot_regions.gptr + (size_t(12) << bytes_per_logical_sector_shift)), [chk](const le<uint32_t> &v) { return v == chk; })) {
			throw std::runtime_error("boot checksum is incorrect");
		}
	}

	const off_t fat_offset = bs_offset + (+bs->reserved_logical_sectors + (!(bs->volume_flags & VolumeFlags::ACTIVE_FAT) ? 0 : +bs->logical_sectors_per_fat) << bs->bytes_per_logical_sector_shift);
	std::tie(fat_mapping, fat) = page_aligned_mmap<le<uint32_t>>(this->dev_fd, fat_offset, +bs->logical_sectors_per_fat << bs->bytes_per_logical_sector_shift - 2/*log2(sizeof(uint32_t))*/, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE);
	fat = fat.first(+bs->total_data_clusters + 2);
	{
		size_t length = +bs->logical_sectors_per_fat << bs->bytes_per_logical_sector_shift;
		posix::madvise(fat.data(), length, POSIX_MADV_RANDOM);
		posix::madvise(fat.data(), length, POSIX_MADV_WILLNEED);
	}
	if (fat[0] != UINT32_C(0xFFFFFFF8)) {
		throw std::runtime_error("invalid media type in FAT");
	}

	bool alloc_bitmap_found = false;
	this->for_each_root_dir_entry_set(
		[&](DirectoryEntrySet &&entry_set) mutable {
			if (entry_set.primary.generic_primary.entry_type == ALLOC_BITMAP &&
				!(entry_set.primary.alloc_bitmap.flags & BitmapFlags::BITMAP_ID) == !(bs->volume_flags & VolumeFlags::ACTIVE_FAT))
			{
				alloc_bitmap_found = true;
				return false;
			}
			return true;
		}
	);
	if (!alloc_bitmap_found) {
		throw std::runtime_error("missing Allocation Bitmap DirectoryEntry in root directory");
	}
}

FileDescriptor::MemoryMapping FileSystem::mmap_data(const DirectoryEntry &entry, int prot) {
	const size_t bytes_per_cluster = bs->bytes_per_cluster();
	auto mapping = dev_fd.mmap(cluster_offset(entry.first_cluster()), entry.data_length() + (bytes_per_cluster - 1) & -bytes_per_cluster, prot, MAP_SHARED);
	this->for_each_extent(entry,
		[&, addr = static_cast<std::byte *>(mapping.data())](const FiniteInterval<uint32_t> &extent) mutable {
			size_t len = extent.length() << bs->bytes_per_cluster_shift();
			if (addr != mapping.data()) {
				_unused auto ret = posix::mmap(addr, len, prot, MAP_SHARED | MAP_FIXED, dev_fd, cluster_offset(extent.lower()));
				assert(ret == addr);
			}
			addr += len;
		}
	);
	return mapping;
}


_nodiscard ssize_t ExtentIO::read(void *buf, size_t n) {
	if (_unlikely(n == 0)) {
		return 0;
	}
	off_t remaining = extent.length();
	if (remaining <= 0) {
		return -1;
	}
	ssize_t ret = fd.pread(buf, static_cast<size_t>(std::min<off_t>(n, remaining)), extent.lower());
	if (ret > 0) {
		extent.lower(extent.lower() + ret);
	}
	return ret;
}

_nodiscard size_t ExtentIO::write(const void *buf, size_t n) {
	if (_unlikely(n == 0)) {
		return 0;
	}
	off_t remaining = extent.length();
	if (remaining <= 0) {
		return 0;
	}
	size_t ret = fd.pwrite(buf, static_cast<size_t>(std::min<off_t>(n, remaining)), extent.lower());
	extent.lower(extent.lower() + ret);
	return ret;
}


ClusterChainIO::ClusterChainIO(FileSystem &fs, uint32_t starting_cluster, off_t starting_position)
	:	fs(fs), extent_io(fs.dev_fd, {}), extent_itr(fs.fat, starting_cluster)
{
	if (starting_cluster < 2 || starting_cluster - 2 >= +fs.boot_sector().total_data_clusters) {
		throw std::invalid_argument("invalid FirstCluster");
	}
	for (;;) {
		this->ensure_extent();
		auto extent_size = extent_io.extent.length();
		if (starting_position < extent_size) {
			break;
		}
		starting_position -= extent_size;
		extent_io.extent = { };
	}
	extent_io.extent.lower(extent_io.extent.lower() + starting_position);
}

_nodiscard ssize_t ClusterChainIO::read(void *buf, size_t n) {
	if (_unlikely(n == 0)) {
		return 0;
	}
	this->ensure_extent();
	return extent_io.read(buf, n);
}

_nodiscard size_t ClusterChainIO::write(const void *buf, size_t n) {
	if (_unlikely(n == 0)) {
		return 0;
	}
	this->ensure_extent();
	return extent_io.write(buf, n);
}

void ClusterChainIO::ensure_extent() {
	if (_unlikely(extent_io.extent.empty())) {
		if (extent_itr == ClusterChainExtentIterator{}) {
			throw std::underflow_error("premature end of cluster chain");
		}
		extent_io.extent = { fs.cluster_offset(extent_itr->lower()), fs.cluster_offset(extent_itr->upper()) };
		++extent_itr;
	}
}


} // namespace exfat


#include "common/io.tcc"

template class Readable<exfat::ExtentIO>;
template class Writable<exfat::ExtentIO>;

template class Readable<exfat::ClusterChainIO>;
template class Writable<exfat::ClusterChainIO>;
