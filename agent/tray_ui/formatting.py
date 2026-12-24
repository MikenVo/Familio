def duration(seconds):
    if 0 < seconds < 60:
        return "< 1 phút"
    hours, minutes = divmod(seconds // 60, 60)
    if hours and not minutes:
        return f"{hours} giờ"
    return (f"{hours} giờ " if hours else "") + f"{minutes} phút"
